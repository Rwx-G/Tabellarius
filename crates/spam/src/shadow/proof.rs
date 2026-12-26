//! What the labels show of the filter, week by week, and what they do not.
//!
//! Spam that reaches the Inbox is rare, and only some of the messages are
//! labeled. So a count of the spam that was found says little by itself: beside
//! it is the most there may be, which is too low one time in twenty at most, however
//! often whoever labels looks at it.
//!
//! That holds for an even draw alone. The messages of a week that would have
//! reached an Inbox are of two kinds, which are drawn apart: those that somebody
//! else would not have got, and the rest. Of each kind the labels that count for
//! the draw are those of its lowest numbers, up to the first message nobody
//! looked at. Who takes the messages in the order of the draw has them all count.
//! The first kind is small, and has no bound of its own: what is not labeled of it
//! may be spam.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tabellarius_types::limits::{
    SHADOW_PROOF_DAYS, SHADOW_PROOF_LABELS, SHADOW_PROOF_MISSED_PER_WEEK, SHADOW_PROOF_SPAM,
};

use super::DAY_MS;
use super::bound::{Looks, most_spam};
use super::report::{Count, Counted, Report};
use super::sample::Label;
use super::told::Waits;

/// The kind of a message that is drawn, by whom it would have reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The Inbox of everybody.
    Inbox,
    /// The Inbox of somebody, and not that of somebody else.
    Both,
    /// The Inbox of nobody.
    Caught,
}

impl Kind {
    /// The kind of a message, by what it is counted as.
    pub(super) const fn of(is_caught: bool, is_inboxed: bool) -> Self {
        match (is_caught, is_inboxed) {
            (true, true) => Self::Both,
            (true, false) => Self::Caught,
            (false, _) => Self::Inbox,
        }
    }

    /// Its name in the counts, which never changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Both => "inbox-and-caught",
            Self::Caught => "caught",
        }
    }
}

/// A message of the sample, for what is shown of its week.
#[derive(Clone, Debug)]
pub(super) struct Row {
    pub(super) draw: i64,
    pub(super) kind: Kind,
    /// Whether it is caught, and from somebody the account knows.
    pub(super) is_known: bool,
    pub(super) label: Option<Label>,
    /// Whether it was opened.
    pub(super) is_opened: bool,
    /// Whether its label was given without that.
    pub(super) is_from_list: bool,
    /// Whether its label changed after the decision of the filter was shown.
    pub(super) is_revised: bool,
}

impl Row {
    /// Whether somebody said what it is, or saw it and did not.
    fn is_judged(&self) -> bool {
        self.label.is_some() || self.is_opened
    }

    /// Whether it counts as spam: one that was seen and is not labeled does.
    fn is_spam(&self) -> bool {
        self.is_judged() && self.label != Some(Label::Wanted)
    }
}

/// What the labels show of the messages of one week.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeekLabels {
    /// When the week began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// The messages that would have reached the Inbox of somebody, in the sample
    /// or not. A copy the draw never had is among them, unless it was caught.
    pub inbox: u64,
    /// Those of them that are in the sample.
    pub inbox_in_sample: u64,
    /// Those of them that are labeled.
    pub inbox_labeled: u64,
    /// Those of them that are labeled as spam.
    pub missed: u64,
    /// Those of them that were opened and are not labeled. They count as spam in
    /// what follows.
    pub undecided: u64,
    /// The most spam there may be among them all. It is the count itself when
    /// each was looked at. One that the draw never had may be spam.
    pub missed_at_most: u64,
    /// The labels that are still needed, in the order of the draw, to show that
    /// no more were missed than may be, if no other spam is found: none when the
    /// sample cannot show it any more.
    pub to_label: Option<u64>,
    /// The messages that Junk or a refusal would have kept from somebody, in the
    /// sample or not.
    pub caught: u64,
    /// Those of them that are labeled.
    pub caught_labeled: u64,
    /// Those of them that are labeled as wanted.
    pub false_positives: u64,
    /// Those of these whose author the account knows.
    pub known_false_positives: u64,
    /// The labels that were given from the list, without opening the message.
    pub from_list: u64,
    /// The labels that changed after the decision of the filter was shown.
    pub revised: u64,
    /// The copies that the draw never had, too large or not written. Nobody can
    /// label them.
    pub not_drawn: u64,
}

/// The messages of one kind that would have reached an Inbox in one week.
struct Drawn<'a> {
    /// How many there are, in the sample or not.
    all: u64,
    /// Those of the sample, in the order of the draw.
    rows: Vec<&'a Row>,
    /// How many of `rows` have the lowest numbers of them all: one above may be
    /// there for its label alone, when others left.
    even: usize,
}

impl<'a> Drawn<'a> {
    /// `limit` is the lowest number that left the sample.
    fn new(counted: u64, mut rows: Vec<&'a Row>, limit: i64) -> Self {
        rows.sort_by_key(|row| row.draw);
        Self {
            all: counted.max(rows.len() as u64),
            even: rows.partition_point(|row| row.draw < limit),
            rows,
        }
    }

    /// How many of them are labeled so.
    fn labeled(&self, label: Label) -> u64 {
        let rows = self.rows.iter();
        rows.filter(|row| row.label == Some(label)).count() as u64
    }

    /// How many of the sample have no label.
    fn left(&self) -> u64 {
        let rows = self.rows.iter();
        rows.filter(|row| row.label.is_none()).count() as u64
    }

    fn has_all(&self) -> bool {
        self.rows.len() as u64 == self.all
    }

    /// The most spam there may be when nothing is taken from the draw.
    fn not_wanted(&self) -> u64 {
        self.all - self.labeled(Label::Wanted)
    }

    /// The most spam there may be.
    fn at_most(&self) -> u64 {
        let even = self.rows.iter().take(self.even);
        let looks = even.take_while(|row| row.is_judged());
        let looks: Vec<_> = looks.map(|row| row.is_spam()).collect();
        // What was found out of order is known all the same.
        let spam = self.rows.iter().filter(|row| row.is_spam()).count() as u64;
        most_spam(self.all, &looks).clamp(spam, self.not_wanted())
    }

    /// The labels that are needed to show that `allowed` are spam at most, if
    /// none of them is. A message that was opened and has none needs one too.
    fn to_label(&self, allowed: u64) -> Option<u64> {
        if self.labeled(Label::Spam) > allowed {
            return None;
        }
        if self.all <= allowed {
            return Some(0);
        }
        let mut looks = Looks::new(self.all, allowed + 1);
        let mut left = 0;
        for row in self.rows.iter().take(self.even) {
            looks.look(row.label == Some(Label::Spam));
            left += u64::from(row.label.is_none());
            if looks.are_too_many() {
                return Some(left);
            }
        }
        // Each of them, when the sample has each.
        self.has_all().then(|| self.left())
    }
}

/// What the labels of `rows` show of the week that began at `week_unix_ms`, of
/// which `counts` are the counts. `limits` are the lowest numbers that left the
/// sample: of the rest, and of the messages that are caught.
pub(super) fn week_labels(
    week_unix_ms: i64,
    rows: &[Row],
    counts: &[Count],
    limits: [i64; 2],
) -> WeekLabels {
    let counted = |what: Counted, name: &str| -> u64 {
        let counts = counts.iter().filter(|count| {
            count.week_unix_ms == week_unix_ms && count.what == what.name() && count.name == name
        });
        counts.map(|count| count.count).sum()
    };
    let drawn = |kind: Kind| {
        let of_it = rows.iter().filter(|row| row.kind == kind).collect();
        let limit = limits[usize::from(kind != Kind::Inbox)];
        Drawn::new(counted(Counted::Drawn, kind.name()), of_it, limit)
    };
    let how_many = |of_it: &dyn Fn(&Row) -> bool| rows.iter().filter(|row| of_it(row)).count();
    let how_many = |of_it: &dyn Fn(&Row) -> bool| how_many(of_it) as u64;
    let [inbox, both, caught] = [Kind::Inbox, Kind::Both, Kind::Caught].map(drawn);
    let is_inboxed = |row: &Row| row.kind != Kind::Caught;
    let is_caught = |row: &Row| row.kind != Kind::Inbox;
    let all_drawn = inbox.all + both.all + caught.all;
    let not_drawn = counted(Counted::Message, "").saturating_sub(all_drawn);
    let never_drawn = |kind: Kind| counted(Counted::NotDrawn, kind.name());
    // Each may be spam that nobody will find.
    let out_of_reach = not_drawn.saturating_sub(never_drawn(Kind::Caught));
    let allowed = SHADOW_PROOF_MISSED_PER_WEEK
        .checked_sub(out_of_reach)
        .and_then(|allowed| allowed.checked_sub(both.labeled(Label::Spam)));
    let to_label = allowed
        .filter(|_| both.has_all())
        .and_then(|allowed| Some(both.left() + inbox.to_label(allowed)?));
    WeekLabels {
        week_unix_ms,
        inbox: inbox.all + both.all + out_of_reach,
        inbox_in_sample: how_many(&is_inboxed),
        inbox_labeled: how_many(&|row| is_inboxed(row) && row.label.is_some()),
        missed: how_many(&|row| is_inboxed(row) && row.label == Some(Label::Spam)),
        undecided: how_many(&|row| is_inboxed(row) && row.is_opened && row.label.is_none()),
        missed_at_most: inbox.at_most() + both.not_wanted() + out_of_reach,
        to_label,
        caught: both.all + caught.all + never_drawn(Kind::Both) + never_drawn(Kind::Caught),
        caught_labeled: how_many(&|row| is_caught(row) && row.label.is_some()),
        false_positives: how_many(&|row| is_caught(row) && row.label == Some(Label::Wanted)),
        known_false_positives: how_many(&|row| row.is_known && row.label == Some(Label::Wanted)),
        from_list: how_many(&|row| row.is_from_list && row.label.is_some()),
        revised: how_many(&|row| row.is_revised),
        not_drawn,
    }
}

/// How something that has to be shown stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shown {
    /// It is.
    Shown,
    /// Not yet: more copies, or more labels, may.
    NotYet,
    /// It is not so.
    NotMet,
}

/// What the filter has to show before a server depends on it (SM-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// Copies came for [`SHADOW_PROOF_DAYS`].
    Days,
    /// There are [`SHADOW_PROOF_LABELS`].
    Labels,
    /// [`SHADOW_PROOF_SPAM`] of them are spam.
    Spam,
    /// No week that is over has more than [`SHADOW_PROOF_MISSED_PER_WEEK`] missed.
    Missed,
    /// Every message that is caught in these weeks is labeled.
    CaughtLabeled,
    /// None that is caught comes from a Known correspondent and is wanted, and
    /// there was mail from some.
    KnownCorrespondents,
}

/// What a Shadow mode shows of the filter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// All of it together.
    pub shown: Shown,
    /// Each condition.
    pub conditions: Vec<(Condition, Shown)>,
}

impl Report {
    /// How far the labeling is, all the weeks together.
    pub fn progress(&self) -> Progress {
        let mut progress = Progress::default();
        for alike in &self.sample {
            if let Some(label) = &alike.label {
                progress.labeled += alike.count;
                if label == Label::Spam.name() {
                    progress.spam += alike.count;
                }
            }
        }
        progress
    }

    /// What it shows of the filter.
    pub fn proof(&self) -> Proof {
        let once = |is_so: bool| if is_so { Shown::Shown } else { Shown::NotYet };
        let days = self.first_at_unix_ms.zip(self.last_at_unix_ms);
        let days = days.map_or(0, |(first, last)| last.saturating_sub(first) / DAY_MS);
        let Progress { labeled, spam } = self.progress();
        let weeks = &self.weeks;
        // There is always one that is not over: it is not counted yet.
        let mut withheld = self.withheld.iter();
        let has_all = !weeks.is_empty() && withheld.all(|week| week.waits == Waits::UnderWay);
        let missed = if weeks
            .iter()
            .any(|week| week.missed > SHADOW_PROOF_MISSED_PER_WEEK)
        {
            Shown::NotMet
        } else {
            let is_shown = |week: &WeekLabels| week.missed_at_most <= SHADOW_PROOF_MISSED_PER_WEEK;
            once(has_all && weeks.iter().all(is_shown))
        };
        let caught = has_all && weeks.iter().all(|week| week.caught_labeled == week.caught);
        let known = if weeks.iter().any(|week| week.known_false_positives > 0) {
            Shown::NotMet
        } else {
            once(caught && self.count(Counted::KnownCorrespondent) > 0)
        };
        let conditions = vec![
            (Condition::Days, once(days >= SHADOW_PROOF_DAYS)),
            (Condition::Labels, once(labeled >= SHADOW_PROOF_LABELS)),
            (Condition::Spam, once(spam >= SHADOW_PROOF_SPAM)),
            (Condition::Missed, missed),
            (Condition::CaughtLabeled, once(caught)),
            (Condition::KnownCorrespondents, known),
        ];
        let worst = conditions.iter().map(|(_, shown)| *shown).max();
        Proof {
            shown: worst.unwrap_or(Shown::NotYet),
            conditions,
        }
    }
}

/// How far the labeling is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// The labels.
    pub labeled: u64,
    /// Those that say spam.
    pub spam: u64,
}

/// What the labels show of each week: `rows` has those of the weeks with a
/// message in the sample.
pub(super) fn weeks(
    rows: &BTreeMap<i64, Vec<Row>>,
    counts: &[Count],
    limits: [i64; 2],
) -> Vec<WeekLabels> {
    let mut weeks: Vec<i64> = counts.iter().map(|count| count.week_unix_ms).collect();
    weeks.extend(rows.keys());
    weeks.sort_unstable();
    weeks.dedup();
    let labels = weeks.into_iter().map(|week| {
        let rows = rows.get(&week).map(Vec::as_slice).unwrap_or_default();
        week_labels(week, rows, counts, limits)
    });
    labels.collect()
}

#[cfg(test)]
#[path = "proof_tests.rs"]
mod tests;
