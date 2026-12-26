//! The order in which the messages are labeled, and what the sample keeps of how
//! each was.
//!
//! Until a message has a label, nothing here says what the filter decided of it:
//! who knows would agree with the filter, and the labels would prove nothing.

use std::collections::BTreeMap;

use tabellarius_store::{DatabaseName, JournalTx, Store, StoreError, TxError};
use tabellarius_types::limits::{SHADOW_QUEUE_REST_PART, SHADOW_SAMPLE_PER_PAGE};

use super::proof::Progress;
use super::sample::{Label, message};
use super::told::{Untold, WEEK_MS, Waits, mark, over_before, waits};
use super::{DAY_MS, week_of};
use crate::family::SpamFamily;

/// How the label of a message was given, by whether the message was opened.
const FROM_MESSAGE: &str = "message";
/// See [`FROM_MESSAGE`].
pub(super) const FROM_LIST: &str = "list";

/// How the queue mixes the two kinds.
///
/// It has every message that is caught, and the lowest numbers of the rest: one in
/// [`SHADOW_QUEUE_REST_PART`]. The place of a message is its number over the
/// highest its kind has there. The two kinds of a full sample left it from
/// different numbers on, and a place out of the whole draw would have the end of
/// the queue be of one kind.
pub(super) struct Queue {
    /// One past the highest number of the rest in the queue.
    rest_end: i64,
    /// One past the highest number of those that are caught.
    caught_end: i64,
}

impl Queue {
    /// The one of a sample that numbers left from `limits` on: those of the rest,
    /// and those of the messages that are caught.
    pub(super) fn of([rest, caught]: [i64; 2]) -> Self {
        Self {
            rest_end: (rest / SHADOW_QUEUE_REST_PART).max(1),
            caught_end: caught.max(1),
        }
    }

    pub(super) async fn read(store: &Store) -> Result<Self, StoreError> {
        let read = store.read(DatabaseName::Shadow, |connection| {
            let mut select =
                connection.prepare("SELECT rest_limit, caught_limit FROM spam_shadow_state")?;
            let mut rows = select.query([])?;
            rows.next()?
                .map(|row| Ok([row.get(0)?, row.get(1)?]))
                .transpose()
        });
        Ok(Self::of(read.await?.unwrap_or([i64::MAX; 2])))
    }

    /// One past the highest number of the rest in the queue.
    pub(super) const fn rest_end(&self) -> i64 {
        self.rest_end
    }

    /// Whether a message is in it, while it has no label.
    pub(super) const fn has(&self, is_caught: bool, draw: i64) -> bool {
        is_caught || draw < self.rest_end
    }

    /// The place of a message, both kinds over one denominator.
    fn place(&self, is_caught: bool, draw: i64) -> i128 {
        i128::from(draw) * i128::from(self.other_end(is_caught))
    }

    /// The highest number of a kind that is not past `place`.
    fn up_to(&self, is_caught: bool, place: i128) -> i64 {
        let draw = place.div_euclid(self.other_end(is_caught).into());
        i64::try_from(draw).unwrap_or(i64::MAX)
    }

    const fn other_end(&self, is_caught: bool) -> i64 {
        if is_caught {
            self.rest_end
        } else {
            self.caught_end
        }
    }
}

/// The next message to be labeled after the message `after`, or the first one, as
/// the queue mixes them: the place of a message says nothing of its kind. Past
/// its end it begins again, with those that were left without a label.
pub async fn next_to_label(store: &Store, after: Option<i64>) -> Result<Option<i64>, StoreError> {
    let queue = Queue::read(store).await?;
    let read = store.read(DatabaseName::Shadow, move |connection| {
        let mut select =
            connection.prepare("SELECT is_caught, draw FROM spam_shadow_messages WHERE id = ?1")?;
        let mut rows = select.query([after])?;
        let from = match rows.next()? {
            Some(row) => queue.place(row.get(0)?, row.get(1)?),
            None => -1,
        };
        let mut select = connection.prepare(
            "SELECT id, draw FROM spam_shadow_messages
             WHERE label IS NULL AND is_caught = ?1 AND draw > ?2 AND draw < ?3
             ORDER BY draw LIMIT 1",
        )?;
        for from in [from, -1] {
            let mut first: Option<(i128, i64)> = None;
            for (is_caught, end) in [(true, i64::MAX), (false, queue.rest_end)] {
                let mut rows = select.query((is_caught, queue.up_to(is_caught, from), end))?;
                if let Some(row) = rows.next()? {
                    let found = (queue.place(is_caught, row.get(1)?), row.get(0)?);
                    first = Some(first.map_or(found, |first| first.min(found)));
                }
            }
            if let Some((_, id)) = first {
                return Ok(Some(id));
            }
        }
        Ok(None)
    });
    read.await
}

/// How far the labeling is.
pub async fn progress(store: &Store) -> Result<Progress, StoreError> {
    let read = store.read(DatabaseName::Shadow, |connection| {
        connection.query_row(
            "SELECT count(label), count(CASE WHEN label = ?1 THEN 1 END)
             FROM spam_shadow_messages",
            [Label::Spam.name()],
            |row| {
                Ok(Progress {
                    labeled: row.get::<_, i64>(0)?.cast_unsigned(),
                    spam: row.get::<_, i64>(1)?.cast_unsigned(),
                })
            },
        )
    });
    read.await
}

/// The messages of a week that are left to label, past the queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOfWeek {
    /// Why there are none yet: a list of one kind would tell what the filter
    /// decided of those that are not in it.
    pub waits: Option<Waits>,
    /// Those that would have reached the Inbox of somebody, in the order of the
    /// draw: [`SHADOW_SAMPLE_PER_PAGE`] at most.
    pub messages: Vec<i64>,
}

/// How many messages of a week have no label, whatever the filter decided of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeekLeft {
    /// When the week began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// The messages.
    pub messages: u64,
    /// Why there is no list of them yet. How many of them are in the queue would
    /// tell of those that are not.
    pub waits: Option<Waits>,
}

/// The weeks that have a message without a label at `now_unix_ms`, the oldest
/// first.
pub async fn weeks_left(store: &Store, now_unix_ms: i64) -> Result<Vec<WeekLeft>, StoreError> {
    let queue = Queue::read(store).await?;
    let read = store.read(DatabaseName::Shadow, move |connection| {
        let mut select = connection
            .prepare("SELECT at, is_caught, draw FROM spam_shadow_messages WHERE label IS NULL")?;
        let mut rows = select.query([])?;
        let mut weeks = BTreeMap::<i64, (u64, Untold)>::new();
        while let Some(row) = rows.next()? {
            let (messages, untold) = weeks.entry(week_of(row.get(0)?)).or_default();
            *messages += 1;
            untold.is_queued |= queue.has(row.get(1)?, row.get(2)?);
        }
        let over_before = over_before(now_unix_ms);
        let weeks = weeks.into_iter();
        let weeks = weeks.map(|(week_unix_ms, (messages, untold))| WeekLeft {
            week_unix_ms,
            messages,
            waits: waits(week_unix_ms, over_before, untold),
        });
        Ok(weeks.collect())
    });
    read.await
}

/// The messages without a label, at `now_unix_ms`, of the week that began at
/// `week_unix_ms`.
pub async fn left_of_week(
    store: &Store,
    week_unix_ms: i64,
    now_unix_ms: i64,
) -> Result<LeftOfWeek, StoreError> {
    let queue = Queue::read(store).await?;
    let read = store.read(DatabaseName::Shadow, move |connection| {
        // All of one moment: a copy that comes meanwhile is in none of it.
        let read = connection.unchecked_transaction()?;
        let end = week_unix_ms.saturating_add(WEEK_MS);
        let is_queued = read.query_row(
            "SELECT EXISTS (SELECT 1 FROM spam_shadow_messages
             WHERE label IS NULL AND at >= ?1 AND at < ?2 AND (is_caught OR draw < ?3))",
            (week_unix_ms, end, queue.rest_end),
            |row| row.get(0),
        )?;
        let untold = Untold {
            is_queued,
            is_unmarked: false,
        };
        let waits = waits(week_unix_ms, over_before(now_unix_ms), untold);
        let mut messages = Vec::new();
        if waits.is_none() {
            let mut select = read.prepare(
                "SELECT id FROM spam_shadow_messages
                 WHERE label IS NULL AND is_inboxed AND at >= ?1 AND at < ?2
                 ORDER BY draw LIMIT ?3",
            )?;
            let most = SHADOW_SAMPLE_PER_PAGE as i64;
            let rows = select.query_map((week_unix_ms, end, most), |row| row.get(0))?;
            messages = rows.collect::<Result<_, _>>()?;
        }
        Ok(LeftOfWeek { waits, messages })
    });
    read.await
}

/// Where the labels and the filter differ, in the weeks that may be told of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Differences {
    /// How many labels these weeks have, whatever they say.
    pub labeled: u64,
    /// Some of the messages.
    pub messages: Vec<i64>,
}

/// The messages whose label is not what the filter decided for somebody, in the
/// order they came: those after `after`, [`SHADOW_SAMPLE_PER_PAGE`] at most, of the
/// weeks that may be told of at `now_unix_ms`.
///
/// One that has a label and is not among them tells as much, so the decision counts
/// as shown for each message of these weeks.
pub async fn differences(
    store: &Store,
    after: Option<i64>,
    now_unix_ms: i64,
) -> Result<Differences, StoreError> {
    let over_before = over_before(now_unix_ms);
    mark(store, over_before).await?;
    differences_marked(store, after, over_before).await
}

/// [`differences`], once the weeks before `over_before` are marked. One with a
/// message that came since is not told of.
pub(super) async fn differences_marked(
    store: &Store,
    after: Option<i64>,
    over_before: i64,
) -> Result<Differences, StoreError> {
    let queue = Queue::read(store).await?;
    let read = store.read(DatabaseName::Shadow, move |connection| {
        // An id is no order: it tells apart those that came at one moment.
        let mut select = connection.prepare("SELECT at FROM spam_shadow_messages WHERE id = ?1")?;
        let mut rows = select.query([after])?;
        let from = match rows.next()? {
            Some(row) => (row.get(0)?, after.unwrap_or(i64::MIN)),
            None => (i64::MIN, i64::MIN),
        };
        let mut select = connection.prepare(
            "SELECT id, (at, id) > (?1, ?2)
                 AND (is_caught AND label = ?3 OR is_inboxed AND label = ?4)
             FROM spam_shadow_messages
             WHERE label IS NOT NULL AND at < ?5
                 AND at - (at + ?6) % ?7 NOT IN (
                     SELECT at - (at + ?6) % ?7 FROM spam_shadow_messages
                     WHERE NOT is_told OR label IS NULL AND (is_caught OR draw < ?8))
             ORDER BY at, id",
        )?;
        let mut rows = select.query((
            from.0,
            from.1,
            Label::Wanted.name(),
            Label::Spam.name(),
            over_before,
            3 * DAY_MS,
            WEEK_MS,
            queue.rest_end,
        ))?;
        let mut found = Differences {
            labeled: 0,
            messages: Vec::new(),
        };
        while let Some(row) = rows.next()? {
            found.labeled += 1;
            if row.get(1)? && found.messages.len() < SHADOW_SAMPLE_PER_PAGE {
                found.messages.push(row.get(0)?);
            }
        }
        Ok(found)
    });
    read.await
}

/// Runs `sql` for each of `ids`, all of them or none, and gives those it changed
/// nothing for.
fn without(tx: &JournalTx<'_>, sql: &str, ids: Vec<i64>) -> Result<Vec<i64>, TxError> {
    let mut missing = Vec::new();
    for id in ids {
        if tx.execute(sql, [id])? == 0 {
            missing.push(id);
        }
    }
    Ok(missing)
}

/// Keeps that the message `id` is shown, and says whether it is in the sample.
/// From then on it counts as missed spam until it has a label.
pub async fn opened(store: &Store, id: i64) -> Result<bool, StoreError> {
    let write = store.write_shadow::<SpamFamily, _>(move |tx| {
        let sql = "UPDATE spam_shadow_messages SET is_opened = 1 WHERE id = ?1";
        Ok(without(tx, sql, vec![id])?)
    });
    Ok(write.await?.is_empty())
}

/// Keeps that the decision of the filter is shown for each of `ids`, and gives
/// those that have no label, or are not in the sample: it may not be shown for
/// them.
pub async fn told(store: &Store, ids: Vec<i64>) -> Result<Vec<i64>, StoreError> {
    let write = store.write_shadow::<SpamFamily, _>(move |tx| {
        let sql = "UPDATE spam_shadow_messages SET is_told = 1
                   WHERE id = ?1 AND label IS NOT NULL";
        Ok(without(tx, sql, ids)?)
    });
    write.await
}

/// A label to give to a message, or to take away from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relabel {
    /// The id of the message.
    pub id: i64,
    /// The label it has, as far as whoever gives the other one knows.
    pub before: Option<Label>,
    /// The one to give it; none to take that one away.
    pub label: Option<Label>,
}

/// What [`label_all`] did not label.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unlabeled {
    /// The messages that are not in the sample any more.
    pub gone: Vec<i64>,
    /// Those that somebody gave another label meanwhile, with that one: it stays.
    pub changed: Vec<(i64, Option<Label>)>,
}

/// Labels each message of `labels`, all at once, and says which it did not. When it
/// returns, the labels are committed. A label that is there already is none that
/// somebody else gave: whoever did not hear of it gives it again.
///
/// A message that has a label stays in the sample. The sample keeps whether the
/// message had been opened, and whether the label changed after the decision of
/// the filter was shown.
pub async fn label_all(store: &Store, labels: Vec<Relabel>) -> Result<Unlabeled, StoreError> {
    let write = store.write_shadow::<SpamFamily, _>(move |tx| {
        let mut not = Unlabeled::default();
        for Relabel { id, before, label } in labels {
            let labeled = tx.execute(
                "UPDATE spam_shadow_messages
                 SET label = ?2,
                     label_from = CASE WHEN ?2 IS NULL THEN NULL
                                       WHEN label IS ?2 THEN label_from
                                       WHEN is_opened THEN ?3
                                       ELSE ?4 END,
                     is_revised = is_revised
                         OR (is_told AND label IS NOT NULL AND label IS NOT ?2)
                 WHERE id = ?1 AND (label IS ?5 OR label IS ?2)",
                (
                    id,
                    label.map(Label::name),
                    FROM_MESSAGE,
                    FROM_LIST,
                    before.map(Label::name),
                ),
            )?;
            if labeled > 0 {
                continue;
            }
            let sql = "SELECT label FROM spam_shadow_messages WHERE id = ?1";
            let there = tx.query_optional(sql, [id], |row| row.get::<_, Option<String>>(0))?;
            match there {
                Some(other) => {
                    let other = other.as_deref().and_then(Label::from_name);
                    not.changed.push((id, other));
                }
                None => not.gone.push(id),
            }
        }
        Ok(not)
    });
    write.await
}

/// Labels the message `id`, or takes its label away, whatever label it has. Says
/// whether it is in the sample.
pub async fn label(store: &Store, id: i64, label: Option<Label>) -> Result<bool, StoreError> {
    let Some(found) = message(store, id).await? else {
        return Ok(false);
    };
    let before = found.sampled.label;
    let not = label_all(store, vec![Relabel { id, before, label }]).await?;
    Ok(not == Unlabeled::default())
}
