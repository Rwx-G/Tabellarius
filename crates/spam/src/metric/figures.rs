//! What the figures of an account say, and what they are worth.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use tabellarius_store::{DatabaseName, MailboxFamily, MailboxName, Store, WhichMessage};
use tabellarius_types::actor::Origin;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::{SPAM_MISTAKES_SHOWN_MAX, SPAM_MOVED_SOON};
use tabellarius_types::week::Week;

use super::count::delivered;
use super::{Mistake, Mistakes, SPAM_METRIC, side};
use crate::learning::{LearningError, Now};

/// One week of an account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WeekFigures {
    /// The messages received in it that the filter put in the Inbox.
    pub inbox: u64,
    /// Those it put in Junk.
    pub junk: u64,
    /// Those among both that the User corrected, whenever they did.
    pub mistakes: Mistakes,
}

/// The figures of an account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Figures {
    /// The weeks that were asked for and have something.
    pub weeks: BTreeMap<Week, WeekFigures>,
    /// Since when mail is counted (UTC Unix milliseconds); none before the first time.
    pub since_unix_ms: Option<i64>,
    /// When the User last moved a message into or out of Junk; none when they never
    /// did. Whoever never does leaves no mistake to count.
    pub last_word_at_unix_ms: Option<i64>,
    /// From when on something was received or moved that is not counted yet, if there
    /// is anything.
    pub not_counted_from_unix_ms: Option<i64>,
    /// How many of the missed messages were in Junk within [`SPAM_MOVED_SOON`] of
    /// their reception, as when the filter of a mail client moves them.
    pub missed_moved_soon: u64,
}

/// The figures of `account` for `weeks`. Asking is no use of the account.
pub async fn figures(
    store: &Store,
    account: AccountId,
    weeks: RangeInclusive<Week>,
) -> Result<Figures, LearningError> {
    // Before the rest: what is counted meanwhile is said to be missing, and not the
    // other way round.
    let not_counted_from_unix_ms = not_counted(store, account).await?;
    let (from, until) = (
        weeks.start().begins_at_unix_ms(),
        weeks.end().ends_at_unix_ms(),
    );
    let read = store.read_aside(DatabaseName::Account(account), move |connection| {
        // All of one moment.
        let read = connection.unchecked_transaction()?;
        let mut figures = Figures::default();
        let mut select = read.prepare("SELECT since, last_word_at FROM spam_metric")?;
        let mut rows = select.query([])?;
        if let Some(row) = rows.next()? {
            figures.since_unix_ms = Some(row.get(0)?);
            figures.last_word_at_unix_ms = row.get(1)?;
        }
        let mut select = read
            .prepare("SELECT week, inbox, junk FROM spam_weeks WHERE week >= ?1 AND week < ?2")?;
        let mut rows = select.query([from, until])?;
        while let Some(row) = rows.next()? {
            let week = figures.weeks.entry(Week::of(row.get(0)?)).or_default();
            week.inbox = row.get::<_, i64>(1)?.cast_unsigned();
            week.junk = row.get::<_, i64>(2)?.cast_unsigned();
        }
        let soon = milliseconds(SPAM_MOVED_SOON);
        let mut select = read.prepare(
            "SELECT mistake, received_at, said_at FROM spam_mistakes
             WHERE received_at >= ?1 AND received_at < ?2",
        )?;
        let mut rows = select.query([from, until])?;
        while let Some(row) = rows.next()? {
            let Some(mistake) = Mistake::from_name(&row.get::<_, String>(0)?) else {
                continue;
            };
            let (received_at, said_at): (i64, i64) = (row.get(1)?, row.get(2)?);
            let week = figures.weeks.entry(Week::of(received_at)).or_default();
            week.mistakes.add(mistake);
            let is_soon = (0..=soon).contains(&said_at.saturating_sub(received_at));
            figures.missed_moved_soon += u64::from(mistake == Mistake::MissedSpam && is_soon);
        }
        Ok(figures)
    });
    Ok(Figures {
        not_counted_from_unix_ms,
        ..read.await?
    })
}

/// When the first thing happened to `account` that its figures do not have.
async fn not_counted(store: &Store, account: AccountId) -> Result<Option<i64>, LearningError> {
    let now = Now::of(store)?;
    let name = DatabaseName::Account(account);
    let found =
        store.first_unread::<MailboxFamily, _>(SPAM_METRIC.id, name, name, move |op, of| {
            let says = || op.moves().iter().any(|moved| side(moved).is_some());
            match delivered(&op, now) {
                Some((_, judged)) => Some(judged.received_at_unix_ms),
                None => {
                    (of.origin == Origin::User && says()).then(|| of.at_unix_ms.min(now.latest))
                }
            }
        });
    Ok(found.await?)
}

/// A message the filter was wrong about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MistakenMessage {
    /// The message, which may be gone.
    pub message: MessageId,
    /// What was wrong.
    pub mistake: Mistake,
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// When the User moved it.
    pub said_at_unix_ms: i64,
    /// Where it is now, by name and UID; nowhere when it was deleted.
    pub places: Vec<(MailboxName, u32)>,
}

/// Some of the messages the filter was wrong about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MistakenMessages {
    /// Those received last, the latest first: [`SPAM_MISTAKES_SHOWN_MAX`] at most.
    pub messages: Vec<MistakenMessage>,
    /// How many were received before those.
    pub others: u64,
}

/// The messages of `account`, received in `weeks`, that the filter was wrong about.
pub async fn mistakes(
    store: &Store,
    account: AccountId,
    weeks: RangeInclusive<Week>,
) -> Result<MistakenMessages, LearningError> {
    let (from, until) = (
        weeks.start().begins_at_unix_ms(),
        weeks.end().ends_at_unix_ms(),
    );
    let read = store.read_aside(DatabaseName::Account(account), move |connection| {
        let mut select = connection.prepare(
            "SELECT message_id, mistake, received_at, said_at FROM spam_mistakes
             WHERE received_at >= ?1 AND received_at < ?2
             ORDER BY received_at DESC, message_id DESC",
        )?;
        let mut rows = select.query([from, until])?;
        let mut found = MistakenMessages::default();
        while let Some(row) = rows.next()? {
            if found.messages.len() == SPAM_MISTAKES_SHOWN_MAX {
                found.others += 1;
                continue;
            }
            let id = std::num::NonZeroU64::new(row.get::<_, i64>(0)?.cast_unsigned());
            let mistake = Mistake::from_name(&row.get::<_, String>(1)?);
            if let Some((id, mistake)) = id.zip(mistake) {
                found.messages.push(MistakenMessage {
                    message: tabellarius_types::id::AllocatedId::from_allocated(id),
                    mistake,
                    received_at_unix_ms: row.get(2)?,
                    said_at_unix_ms: row.get(3)?,
                    places: Vec::new(),
                });
            }
        }
        Ok(found)
    });
    let mut found = read.await?;
    for message in &mut found.messages {
        let which = WhichMessage::Message(message.message);
        let there = store.judged_messages(account, which).await?;
        message.places = there.into_iter().flat_map(|it| it.places).collect();
    }
    Ok(found)
}
