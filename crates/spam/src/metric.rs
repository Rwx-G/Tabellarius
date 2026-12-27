//! How often the filter is wrong, by account and week (FR-34).
//!
//! A mistake is a message on which the filter and the last word of the User disagree.
//! There is one row for each, which goes when they agree again: nothing is added up
//! that a User may take back.
//!
//! The figures have a consumer of their own ([`SPAM_METRIC`]), beside the learner. What
//! an account is told to forget was a mistake all the same. They are made of the log
//! alone: how the filter judged a message is noted when its delivery is read, so a message
//! that was moved and is gone when that is read counts as any other.

mod count;
mod figures;

use serde::{Deserialize, Serialize};
use tabellarius_store::{Consumer, DatabaseKind, MessageMove, Presence, Tx, TxError};
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::week::Week;

use crate::decision::Decision;
use crate::family::SpamOp;
use crate::learning::word::{Word, word};
use crate::record::VerdictRecord;
use crate::standing::Standing;

pub(crate) use count::{count, prune};
pub use figures::{Figures, MistakenMessage, MistakenMessages, WeekFigures, figures, mistakes};

/// The op-logged table of the mistakes.
pub(crate) const MISTAKES: &str = "spam_mistakes";
/// The op-logged table of how the filter judged each message there is.
pub(crate) const JUDGED: &str = "spam_judged";
/// The op-logged table of what the filter judged each week.
pub(crate) const WEEKS: &str = "spam_weeks";
/// The op-logged table, of one row, of what the figures are worth.
pub(crate) const METRIC: &str = "spam_metric";

/// The consumer of the op logs of the accounts that counts the mistakes.
pub const SPAM_METRIC: Consumer = Consumer {
    id: "spam-metric",
    source: DatabaseKind::Account,
    targets: &[DatabaseKind::Account],
};

/// What the User found the filter to have done wrong with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Mistake {
    /// It put spam in the Inbox.
    MissedSpam,
    /// It put a wanted message in Junk.
    FalsePositive,
    /// The same, though the message named a Known correspondent.
    KnownFalsePositive,
}

impl Mistake {
    /// Every one of them.
    pub const ALL: [Self; 3] = [
        Self::MissedSpam,
        Self::FalsePositive,
        Self::KnownFalsePositive,
    ];

    /// Its name in the tables and in the answers, which never changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissedSpam => "missed-spam",
            Self::FalsePositive => "false-positive",
            Self::KnownFalsePositive => "known-false-positive",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mistake| mistake.name() == name)
    }
}

/// How many mistakes there are of each kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mistakes {
    /// The spam in the Inbox.
    pub missed_spam: u64,
    /// The wanted messages in Junk, those of Known correspondents among them.
    pub false_positives: u64,
    /// Those of Known correspondents.
    pub known_false_positives: u64,
}

impl Mistakes {
    /// Counts one more.
    pub fn add(&mut self, mistake: Mistake) {
        match mistake {
            Mistake::MissedSpam => self.missed_spam += 1,
            Mistake::FalsePositive => self.false_positives += 1,
            Mistake::KnownFalsePositive => {
                self.false_positives += 1;
                self.known_false_positives += 1;
            }
        }
    }
}

/// How the filter judged a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Judged {
    /// What it did wrong, should the User be against it: it says where the filter put
    /// the message, and whether it knew the author, whatever the proof.
    if_wrong: Mistake,
    /// When the server received the message (UTC Unix milliseconds), which is of the
    /// week it counts in.
    received_at_unix_ms: i64,
}

fn if_wrong(record: &VerdictRecord) -> Mistake {
    match (record.decision, record.standing) {
        (Decision::Inbox, _) => Mistake::MissedSpam,
        (Decision::Junk, Some(Standing::Known(_))) => Mistake::KnownFalsePositive,
        (Decision::Junk, _) => Mistake::FalsePositive,
    }
}

/// Where the User has a message since they moved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// In Junk.
    Junk,
    /// Where mail is kept.
    Kept,
    /// Among what a client calls spam, and not in Junk: the message is not wanted, and
    /// nobody told the filter that it is spam.
    Aside,
}

/// Since when a mistake is one, as far as a part of the log says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Since {
    /// Whether it was none at some time in that part, so what was before is over.
    was_none: bool,
    /// When it was one first (UTC Unix milliseconds), after that.
    from: Option<i64>,
}

impl Since {
    fn is_one(&mut self, at_unix_ms: i64) {
        self.from.get_or_insert(at_unix_ms);
    }

    const fn is_none(&mut self) {
        *self = Self {
            was_none: true,
            from: None,
        };
    }

    /// Since when it is one at the end of the part, given the same `before` it.
    fn after(self, before: Option<i64>) -> Option<i64> {
        before.filter(|_| !self.was_none).or(self.from)
    }
}

/// What the moves of a message in a part of the log make of it, whatever the filter did.
/// It says the same in one part as in several.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Said {
    missed_spam: Since,
    false_positive: Since,
}

impl Said {
    /// The User has the message on this `side` from `at_unix_ms` on.
    fn then(&mut self, side: Side, at_unix_ms: i64) {
        match side {
            Side::Junk => {
                self.missed_spam.is_one(at_unix_ms);
                self.false_positive.is_none();
            }
            Side::Kept => {
                self.missed_spam.is_none();
                self.false_positive.is_one(at_unix_ms);
            }
            // It was in Junk or not, and is as little wanted.
            Side::Aside => self.false_positive.is_none(),
        }
    }

    /// Of the mistake the filter can have done.
    const fn of(self, if_wrong: Mistake) -> Since {
        match if_wrong {
            Mistake::MissedSpam => self.missed_spam,
            Mistake::FalsePositive | Mistake::KnownFalsePositive => self.false_positive,
        }
    }
}

/// Where the User has the message since it was `moved`, when that says something.
///
/// A message is in Junk, or kept, by what the filter decided or by what the User did. So
/// this asks for no more than where it is, and not for what was said before.
fn side(moved: &MessageMove) -> Option<Side> {
    Some(match word(moved)? {
        Word::Spam | Word::JunkedAgain => Side::Junk,
        Word::NotWanted if moved.whereabouts.junk == Presence::Seen => Side::Junk,
        Word::NotWanted => Side::Aside,
        Word::Wanted | Word::NotSpam | Word::KeptAgain | Word::Restored | Word::Kept => Side::Kept,
    })
}

/// A row of the mistakes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Row {
    mistake: Mistake,
    /// When the server received the message (UTC Unix milliseconds), which is of the
    /// week the mistake counts in.
    received_at_unix_ms: i64,
    /// When the User said so.
    said_at_unix_ms: i64,
}

/// Has each message be the mistake it is now, or none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetMistakes {
    messages: Vec<(MessageId, Option<Row>)>,
}

/// What the filter judged in one week.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Filed {
    inbox: u64,
    junk: u64,
}

/// Counts what a page of the log has. It goes with the watermark of the page, or it
/// would count twice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountWeeks {
    /// The deliveries, by when their week began (UTC Unix milliseconds).
    weeks: Vec<(i64, Filed)>,
    /// How the messages were judged that came and are still there after the page.
    judged: Vec<(MessageId, Judged)>,
    /// The judged messages that came before it and that it destroys.
    gone: Vec<MessageId>,
    /// When the first op of the page was done. The first page of all says since when
    /// there are figures.
    since_unix_ms: i64,
    /// When the User last moved a message into or out of Junk.
    last_word_at_unix_ms: Option<i64>,
}

/// Forgets the weeks that began before a moment (UTC Unix milliseconds), itself the
/// start of one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneMetric {
    before: i64,
}

fn stored(id: MessageId) -> i64 {
    id.allocated().get().cast_signed()
}

impl SetMistakes {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        let mut set = tx.statement(
            "INSERT INTO spam_mistakes (message_id, mistake, received_at, said_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (message_id) DO UPDATE
                 SET mistake = excluded.mistake, said_at = excluded.said_at",
        )?;
        let mut remove = tx.statement("DELETE FROM spam_mistakes WHERE message_id = ?1")?;
        for &(message, row) in &self.messages {
            let message = stored(message);
            match row {
                Some(row) => set.execute((
                    message,
                    row.mistake.name(),
                    row.received_at_unix_ms,
                    row.said_at_unix_ms,
                ))?,
                None => remove.execute([message])?,
            };
        }
        Ok(())
    }
}

impl CountWeeks {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        for (week, filed) in &self.weeks {
            tx.execute(
                "INSERT INTO spam_weeks (week, inbox, junk) VALUES (?1, ?2, ?3)
                 ON CONFLICT (week) DO UPDATE
                     SET inbox = inbox + excluded.inbox, junk = junk + excluded.junk",
                (week, filed.inbox.cast_signed(), filed.junk.cast_signed()),
            )?;
        }
        let mut note = tx.statement(
            "INSERT INTO spam_judged (message_id, if_wrong, received_at) VALUES (?1, ?2, ?3)",
        )?;
        for (message, judged) in &self.judged {
            let if_wrong = judged.if_wrong.name();
            note.execute((stored(*message), if_wrong, judged.received_at_unix_ms))?;
        }
        let mut forget = tx.statement("DELETE FROM spam_judged WHERE message_id = ?1")?;
        for message in &self.gone {
            forget.execute([stored(*message)])?;
        }
        tx.execute(
            "INSERT INTO spam_metric (id, since, last_word_at) VALUES (1, ?1, ?2)
             ON CONFLICT (id) DO UPDATE
                 SET last_word_at = coalesce(
                     max(last_word_at, excluded.last_word_at),
                     last_word_at, excluded.last_word_at)",
            (self.since_unix_ms, self.last_word_at_unix_ms),
        )?;
        Ok(())
    }
}

impl PruneMetric {
    /// Has the figures from `week` on stay.
    const fn until(week: Week) -> Self {
        Self {
            before: week.begins_at_unix_ms(),
        }
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(
            "DELETE FROM spam_mistakes WHERE received_at < ?1",
            [self.before],
        )?;
        tx.execute(
            "DELETE FROM spam_judged WHERE received_at < ?1",
            [self.before],
        )?;
        tx.execute("DELETE FROM spam_weeks WHERE week < ?1", [self.before])?;
        Ok(())
    }
}

pub(crate) fn golden_samples() -> impl Iterator<Item = SpamOp> {
    let first = std::num::NonZeroU64::MIN;
    let row = Row {
        mistake: Mistake::KnownFalsePositive,
        received_at_unix_ms: 1_796_515_200_000,
        said_at_unix_ms: 1_796_601_600_000,
    };
    let mistakes = SetMistakes {
        messages: vec![
            (MessageId::from_allocated(first), Some(row)),
            (MessageId::from_allocated(first.saturating_add(1)), None),
        ],
    };
    let week = Week::of(row.received_at_unix_ms);
    let filed = Filed {
        inbox: 300,
        junk: 2,
    };
    let weeks = CountWeeks {
        weeks: vec![(week.begins_at_unix_ms(), filed)],
        judged: vec![(
            MessageId::from_allocated(first.saturating_add(2)),
            Judged {
                if_wrong: Mistake::FalsePositive,
                received_at_unix_ms: row.received_at_unix_ms,
            },
        )],
        gone: vec![MessageId::from_allocated(first)],
        since_unix_ms: row.received_at_unix_ms,
        last_word_at_unix_ms: Some(row.said_at_unix_ms),
    };
    [
        SpamOp::SetMistakes(mistakes),
        SpamOp::CountWeeks(weeks),
        SpamOp::PruneMetric(PruneMetric::until(week)),
    ]
    .into_iter()
}

#[cfg(test)]
mod tests {
    use tabellarius_store::{Move, PlaceKind, Whereabouts};

    use super::*;
    use crate::author::AuthorProof;
    use crate::decision::Thresholds;
    use crate::findings::{AccountFindings, ServerFindings};

    const SIDES: [Side; 3] = [Side::Junk, Side::Kept, Side::Aside];

    /// Every pair of what the filter did and a side, with the mistake there before and
    /// without: the two alone tell, but for a message that is put aside.
    #[test]
    fn a_mistake_is_a_decision_the_user_is_against() {
        for if_wrong in Mistake::ALL {
            for before in [None, Some(1)] {
                for side in SIDES {
                    let now = before.or(Some(2));
                    let expected = match (if_wrong, side) {
                        (Mistake::MissedSpam, Side::Aside) => before,
                        (Mistake::MissedSpam, side) => now.filter(|_| side == Side::Junk),
                        (_, side) => now.filter(|_| side == Side::Kept),
                    };
                    let mut said = Said::default();
                    said.then(side, 2);
                    let found = said.of(if_wrong).after(before);
                    assert_eq!(found, expected, "{if_wrong:?} {before:?} {side:?}");
                }
            }
        }
    }

    /// Five moves say the same in one page of the log as in one page each, and since when
    /// as well.
    #[test]
    fn it_is_the_same_where_a_page_ends() {
        let mut logs = vec![Vec::new()];
        for _ in 0..5 {
            let longer = |log: &Vec<Side>| SIDES.map(|side| [&log[..], &[side]].concat());
            logs = logs.iter().flat_map(longer).collect();
        }
        for (log, if_wrong) in logs.iter().flat_map(|log| Mistake::ALL.map(|it| (log, it))) {
            for before in [None, Some(1)] {
                let mut in_one = Said::default();
                let mut each = before;
                for (side, at) in log.iter().zip(2..) {
                    in_one.then(*side, at);
                    let mut page = Said::default();
                    page.then(*side, at);
                    each = page.of(if_wrong).after(each);
                }
                let found = in_one.of(if_wrong).after(before);
                assert_eq!(found, each, "{if_wrong:?} {before:?} {log:?}");
            }
        }
    }

    /// Where a message is to be seen decides, whatever was done to have it there, and
    /// what was done decides for one that is in both.
    #[test]
    fn a_side_is_where_the_message_is_to_be_seen() {
        use PlaceKind::{Junk, JunkByName, Kept, Trash};
        use Presence::{Absent, Marked, Seen};
        let put = |from, to| Move::Put { from, to };
        let kinds = [Junk, Trash, JunkByName, Kept];
        let puts = kinds.into_iter().flat_map(|from| {
            let of = [Some(from), None];
            of.into_iter()
                .flat_map(move |from| kinds.map(|to| put(from, to)))
        });
        let others = kinds
            .into_iter()
            .flat_map(|of| [Move::Left(of), Move::Back(of)]);
        let what: Vec<_> = puts.chain(others).collect();
        let of = |what, junk, kept| {
            side(&MessageMove {
                message: MessageId::from_allocated(std::num::NonZeroU64::MIN),
                what,
                whereabouts: Whereabouts { junk, kept },
            })
        };
        for what in what {
            for hidden in [Absent, Marked] {
                // Within Junk nothing is said.
                let is_within = what == put(Some(Junk), Junk);
                let is_there = !matches!(what, Move::Put { to: Kept, .. } | Move::Back(Kept));
                if is_there && !is_within {
                    assert_eq!(of(what, Seen, hidden), Some(Side::Junk), "{what:?}");
                }
                let is_there = !matches!(what, Move::Put { to: Junk, .. } | Move::Back(Junk));
                if is_there {
                    assert_eq!(of(what, hidden, Seen), Some(Side::Kept), "{what:?}");
                }
            }
        }
        for (what, side) in [
            (put(Some(Kept), Junk), Some(Side::Junk)),
            (put(Some(Junk), Kept), Some(Side::Kept)),
            (Move::Back(Junk), Some(Side::Junk)),
            (Move::Back(Kept), Some(Side::Kept)),
            (put(Some(Junk), Trash), None),
            (put(Some(Junk), JunkByName), None),
        ] {
            assert_eq!(of(what, Seen, Seen), side, "{what:?}");
        }
        assert_eq!(
            of(put(Some(Junk), JunkByName), Absent, Absent),
            Some(Side::Aside)
        );
        assert_eq!(of(put(Some(Junk), Trash), Absent, Absent), None);
        assert_eq!(of(Move::Left(Junk), Absent, Absent), None);
    }

    #[test]
    fn a_false_positive_of_a_known_correspondent_is_one_of_all() {
        let mut mistakes = Mistakes::default();
        for mistake in Mistake::ALL {
            mistakes.add(mistake);
        }
        assert_eq!(mistakes.missed_spam, 1);
        assert_eq!(mistakes.false_positives, 2);
        assert_eq!(mistakes.known_false_positives, 1);
        for mistake in Mistake::ALL {
            assert_eq!(Mistake::from_name(mistake.name()), Some(mistake));
        }
    }

    /// Whatever the proof: the one that was named is who the User looks for.
    #[test]
    fn what_can_be_wrong_is_told_by_the_verdict() {
        let of = |decision, standing| {
            let account = AccountFindings {
                standing,
                ..AccountFindings::default()
            };
            let server = ServerFindings::default();
            let thresholds = Thresholds::default();
            let record = VerdictRecord::of(&server, &account, thresholds, decision, false);
            if_wrong(&record)
        };
        let known = Some(Standing::Known(AuthorProof::Undetermined));
        assert_eq!(of(Decision::Junk, known), Mistake::KnownFalsePositive);
        assert_eq!(of(Decision::Inbox, known), Mistake::MissedSpam);
        for standing in [None, Some(Standing::NotKnown), Some(Standing::NoAuthor)] {
            assert_eq!(of(Decision::Junk, standing), Mistake::FalsePositive);
            assert_eq!(of(Decision::Inbox, standing), Mistake::MissedSpam);
        }
    }
}
