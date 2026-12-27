//! Reads the log of an account for its figures.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tabellarius_store::{
    Batch, DatabaseName, LoggedOp, MailboxFamily, MailboxOp, Move, PlaceKind, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::{
    SPAM_LEARNER_PAGE_BYTES, SPAM_LEARNER_PAGE_ENTRIES, SPAM_LEARNER_PAGE_MESSAGES,
    SPAM_METRIC_RETENTION, SPAM_MISTAKES_PER_OP,
};
use tabellarius_types::week::Week;
use tokio::time::sleep;

use super::{
    CountWeeks, Filed, Judged, Mistake, PruneMetric, Row, SPAM_METRIC, Said, SetMistakes, if_wrong,
    side, stored,
};
use crate::compute::now as instant;
use crate::family::{SpamFamily, SpamOp};
use crate::learning::{LearningError, Now};
use crate::record::VerdictRecord;

/// The messages looked for at once.
const READ_AT_ONCE: usize = 100;

/// The message a delivery brought, and how the filter judged it; none when it did not.
pub(super) fn delivered(op: &MailboxOp, now: Now) -> Option<(MessageId, Judged)> {
    let MailboxOp::DeliverMessage(delivery) = op else {
        return None;
    };
    let (received_at_unix_ms, verdict) = delivery.verdict()?;
    // One a later build wrote says as little as none.
    let record = VerdictRecord::from_bytes(verdict).ok()?;
    let judged = Judged {
        if_wrong: if_wrong(&record),
        // A clock that was ahead dates nothing after today.
        received_at_unix_ms: received_at_unix_ms.min(now.latest),
    };
    Some((delivery.place()?.id, judged))
}

/// The messages `op` destroyed.
fn destroyed(op: &MailboxOp) -> Vec<MessageId> {
    match op {
        MailboxOp::RemoveMessages(op) => op.destroyed().collect(),
        MailboxOp::DeleteMailbox(op) => op.destroyed().collect(),
        _ => Vec::new(),
    }
}

/// Whether there may be more of the log after `entries`.
fn is_full(entries: &[LoggedOp], (most, bytes): (usize, usize)) -> bool {
    let taken: usize = entries.iter().map(|entry| entry.payload.len()).sum();
    entries.len() >= most || taken >= bytes
}

/// Counts what the next page of the log of `account` has, and says whether there is
/// more. What was counted and its watermark are committed together, after the mistakes:
/// after a stop these are set again to what they are. A page ends with the op that
/// reaches [`SPAM_LEARNER_PAGE_MESSAGES`] messages, for the turn of the others.
///
/// It asks nothing of the messages themselves, which may be gone.
pub(crate) async fn count(
    store: &Store,
    account: AccountId,
    now: Now,
) -> Result<bool, LearningError> {
    const PAGE: (usize, usize) = (SPAM_LEARNER_PAGE_ENTRIES, SPAM_LEARNER_PAGE_BYTES);
    let name = DatabaseName::Account(account);
    let is_first = store.watermark(SPAM_METRIC.id, name, name).await?.is_none();
    let entries = store.consumer_page(SPAM_METRIC.id, name, name, PAGE.0, PAGE.1);
    let entries = entries.await?;
    let (Some(first), Some(last)) = (entries.first(), entries.last()) else {
        return Ok(false);
    };
    let (mut read_to, mut is_more) = (last.seq, is_full(&entries, PAGE));
    let started = instant();
    let mut moved = BTreeMap::<MessageId, Said>::new();
    let mut weeks = BTreeMap::<Week, Filed>::new();
    let mut judged = BTreeMap::<MessageId, Judged>::new();
    let mut gone = BTreeSet::<MessageId>::new();
    let mut last_word_at_unix_ms = None;
    for entry in &entries {
        let Some(op) = entry.decode::<MailboxFamily>() else {
            continue;
        };
        let op = op?;
        if let Some((message, of)) = delivered(&op, now) {
            let filed = weeks.entry(Week::of(of.received_at_unix_ms)).or_default();
            match of.if_wrong {
                Mistake::MissedSpam => filed.inbox += 1,
                Mistake::FalsePositive | Mistake::KnownFalsePositive => filed.junk += 1,
            }
            judged.insert(message, of);
        }
        gone.extend(destroyed(&op));
        if entry.origin == Origin::User {
            let at_unix_ms = entry.at_unix_ms.min(now.latest);
            for it in op.moves() {
                let Some(side) = side(&it) else { continue };
                if is_of_junk(it.what) {
                    last_word_at_unix_ms = last_word_at_unix_ms.max(Some(at_unix_ms));
                }
                moved.entry(it.message).or_default().then(side, at_unix_ms);
            }
        }
        if moved.len() + gone.len() >= SPAM_LEARNER_PAGE_MESSAGES {
            is_more |= entry.seq != read_to;
            read_to = entry.seq;
            break;
        }
    }
    // What came before the page is in the table.
    let asked: BTreeSet<_> = moved.keys().chain(&gone).copied().collect();
    let asked: Vec<_> = asked.into_iter().collect();
    let mut before = HashMap::new();
    for messages in asked.chunks(READ_AT_ONCE) {
        let started = instant();
        before.extend(judged_of(store, account, messages.to_vec()).await?);
        sleep(started.elapsed()).await;
    }
    let mut changed = Vec::new();
    let said: Vec<(MessageId, Said)> = moved.into_iter().collect();
    for said in said.chunks(READ_AT_ONCE) {
        let started = instant();
        let rows = rows_of(store, account, said.iter().map(|(message, _)| *message)).await?;
        changed.extend(said.iter().filter_map(|(message, said)| {
            let judged = judged.get(message).or_else(|| before.get(message))?;
            let row = correction(*judged, rows.get(message), *said)?;
            Some((*message, row))
        }));
        sleep(started.elapsed()).await;
    }
    judged.retain(|message, _| !gone.contains(message));
    gone.retain(|message| before.contains_key(message));
    let write = async |op: SpamOp, is_last: bool| {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now.latest);
        batch.push::<SpamFamily>(op);
        if is_last {
            batch.advance_watermark(SPAM_METRIC.id, name, read_to);
        }
        store.submit_aside(name, batch).await
    };
    for messages in changed.chunks(SPAM_MISTAKES_PER_OP) {
        let messages = messages.to_vec();
        write(SpamOp::SetMistakes(SetMistakes { messages }), false).await?;
    }
    if is_first || !weeks.is_empty() || !gone.is_empty() || last_word_at_unix_ms.is_some() {
        let weeks = weeks.into_iter();
        let counted = CountWeeks {
            weeks: weeks
                .map(|(week, filed)| (week.begins_at_unix_ms(), filed))
                .collect(),
            judged: judged.into_iter().collect(),
            gone: gone.into_iter().collect(),
            since_unix_ms: first.at_unix_ms.min(now.latest),
            last_word_at_unix_ms,
        };
        write(SpamOp::CountWeeks(counted), true).await?;
    } else {
        // An op about nothing would be one more to read the next day.
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now.latest);
        batch.advance_watermark(SPAM_METRIC.id, name, read_to);
        store.submit_aside(name, batch).await?;
    }
    sleep(started.elapsed()).await;
    Ok(is_more)
}

/// Whether the User put something in Junk or took it out by this. A mark that is taken
/// off there is no such move: it undoes one at most, which counted when it was made.
fn is_of_junk(what: Move) -> bool {
    use PlaceKind::Junk;
    matches!(what, Move::Put { from, to } if (from == Some(Junk)) != (to == Junk))
}

/// What becomes of the `row` of a message that was `judged` so, by what the User `said`
/// since: none when it stays as it is.
fn correction(judged: Judged, row: Option<&Row>, said: Said) -> Option<Option<Row>> {
    let before = row.map(|row| row.said_at_unix_ms);
    let since = said.of(judged.if_wrong).after(before);
    (since != before).then(|| {
        since.map(|said_at_unix_ms| Row {
            mistake: judged.if_wrong,
            received_at_unix_ms: judged.received_at_unix_ms,
            said_at_unix_ms,
        })
    })
}

/// How the filter judged some messages, those it did not left out.
async fn judged_of(
    store: &Store,
    account: AccountId,
    messages: Vec<MessageId>,
) -> Result<HashMap<MessageId, Judged>, StoreError> {
    let read = store.read_aside(DatabaseName::Account(account), move |connection| {
        let mut select = connection
            .prepare("SELECT if_wrong, received_at FROM spam_judged WHERE message_id = ?1")?;
        let mut found = HashMap::new();
        for message in messages {
            let mut rows = select.query([stored(message)])?;
            if let Some(row) = rows.next()?
                && let Some(if_wrong) = Mistake::from_name(&row.get::<_, String>(0)?)
            {
                let judged = Judged {
                    if_wrong,
                    received_at_unix_ms: row.get(1)?,
                };
                found.insert(message, judged);
            }
        }
        Ok(found)
    });
    read.await
}

/// The rows there are of some messages.
async fn rows_of(
    store: &Store,
    account: AccountId,
    messages: impl Iterator<Item = MessageId>,
) -> Result<HashMap<MessageId, Row>, StoreError> {
    let messages: Vec<_> = messages.collect();
    let read = store.read_aside(DatabaseName::Account(account), move |connection| {
        let mut select = connection.prepare(
            "SELECT mistake, received_at, said_at FROM spam_mistakes WHERE message_id = ?1",
        )?;
        let mut found = HashMap::new();
        for message in messages {
            let mut rows = select.query([stored(message)])?;
            if let Some(row) = rows.next()?
                && let Some(mistake) = Mistake::from_name(&row.get::<_, String>(0)?)
            {
                let row = Row {
                    mistake,
                    received_at_unix_ms: row.get(1)?,
                    said_at_unix_ms: row.get(2)?,
                };
                found.insert(message, row);
            }
        }
        Ok(found)
    });
    read.await
}

/// Has the figures of `account` go whose week is long over, by the time that is sure:
/// a clock that is ahead takes none.
pub(crate) async fn prune(store: &Store, account: AccountId, now: Now) -> Result<(), StoreError> {
    let kept = i64::try_from(SPAM_METRIC_RETENTION.as_millis()).unwrap_or(i64::MAX);
    let op = PruneMetric::until(Week::of(now.sure.saturating_sub(kept)));
    if now.sure == i64::MIN {
        return Ok(());
    }
    let (name, before) = (DatabaseName::Account(account), op.before);
    let is_due = store.read_aside(name, move |connection| {
        let mut select = connection.prepare(
            "SELECT 1 WHERE EXISTS (SELECT 1 FROM spam_mistakes WHERE received_at < ?1)
                 OR EXISTS (SELECT 1 FROM spam_judged WHERE received_at < ?1)
                 OR EXISTS (SELECT 1 FROM spam_weeks WHERE week < ?1)",
        )?;
        select.exists([before])
    });
    if is_due.await? {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now.latest);
        batch.push::<SpamFamily>(SpamOp::PruneMetric(op));
        store.submit_aside(name, batch).await?;
    }
    Ok(())
}
