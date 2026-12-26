//! What is counted, and the report that stays when Shadow mode ends.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tabellarius_store::{Batch, DatabaseName, Store, StoreError, Tx, decode_payload};

use super::labeling::{FROM_LIST, Queue};
use super::proof::{Kind, Row, WeekLabels, weeks};
use super::sample::Label;
use super::told::{Untold, Waits, mark, over_before, waits};
use super::week_of;
use crate::family::{RejectionLogError, SpamFamily, SpamOp};
use crate::record::{RecordError, in_format};

/// Declares [`Counted`] with the list of its values, which cannot miss one.
macro_rules! counted {
    ($($(#[$about:meta])* $what:ident = $name:literal,)*) => {
        /// What is counted, for each week. Most have a name beside: what is
        /// counted is then told apart by it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Counted {
            $($(#[$about])* $what,)*
        }

        impl Counted {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$what,)*];

            /// Its name in the sample and in the reports, which never changes.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$what => $name,)*
                }
            }
        }
    };
}

counted! {
    /// The copies that were judged.
    Message = "message",
    /// Those judged by the version of the server that is the name.
    ServerVersion = "server-version",
    /// Those whose client nobody said.
    WithoutClient = "without-client",
    /// Those that would have been refused, for the reason whose code is the name.
    RefusalWithheld = "refusal-withheld",
    /// Those whose sender would have had to come back, by the name of the
    /// [answer](super::WithheldAnswer).
    AnswerWithheld = "answer-withheld",
    /// Those whose message is not in the sample, by the name of the
    /// [cause](super::NotKept). One that left it later is not among them.
    NotKept = "not-kept",
    /// The verdicts, by the name of their [outcome](super::Outcome).
    Verdict = "verdict",
    /// The verdicts by the thresholds they were given with: that of Junk, a
    /// space, that of a refusal.
    Thresholds = "thresholds",
    /// The evaluations of the layer that is the name: one for a copy, or one for
    /// a verdict when it is a layer of the accounts.
    Evaluated = "evaluated",
    /// Those that failed: the layer, a space, the name of the
    /// [cause](crate::Cause).
    NotEvaluated = "not-evaluated",
    /// The copies that are not among those judged, by the name of the
    /// [cause](super::Missed).
    Missed = "missed",
    /// The times a copy found the sample gone though the mode was on: the server
    /// was restored from a backup, which does not have it.
    Restored = "restored",
    /// The messages that were drawn, in the sample or not, by the name of their
    /// [kind](super::Kind).
    Drawn = "drawn",
    /// The messages that the draw never had, too large or not written, by the name
    /// of their [kind](super::Kind).
    NotDrawn = "not-drawn",
    /// The verdicts of messages from a Known correspondent, by the name of their
    /// [outcome](super::Outcome).
    KnownCorrespondent = "known-correspondent",
}

/// One count of one week.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    /// When the week began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// The name of what is [`Counted`]: a later build may count more.
    pub what: String,
    /// What it is told apart by; empty when nothing does.
    pub name: String,
    /// How many.
    pub count: u64,
}

/// How many messages of the sample are alike.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleCount {
    /// When the week they came in began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// Whether Junk or a refusal would have kept them from somebody.
    pub is_caught: bool,
    /// Whether they would have come to the Inbox of somebody.
    pub is_inboxed: bool,
    /// The name of their [`Label`](super::Label), none when nobody labeled them.
    pub label: Option<String>,
    /// How many.
    pub count: u64,
}

/// What Shadow mode found. It names nobody, and quotes nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// When the first copy came (UTC Unix milliseconds), none when none did.
    pub first_at_unix_ms: Option<i64>,
    /// When the last one did.
    pub last_at_unix_ms: Option<i64>,
    /// Whether the sample could not be read, so that the rest is unknown.
    pub is_lost: bool,
    /// The counts, by week.
    pub counts: Vec<Count>,
    /// What the sample had, by week.
    pub sample: Vec<SampleCount>,
    /// What the labels show, by week.
    pub weeks: Vec<WeekLabels>,
    /// The weeks of which `weeks` says nothing, for whoever labels. None in a
    /// report that was kept.
    pub withheld: Vec<WithheldWeek>,
}

/// A week of which nothing is told that says what the filter decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithheldWeek {
    /// When it began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// Why.
    pub waits: Waits,
}

/// What a count says of what the filter decided.
enum Telling {
    /// Nothing.
    Nothing,
    /// Its name does, and the sum of its names does not.
    Name,
    /// That it is there does.
    All,
}

impl Counted {
    const fn telling(self) -> Telling {
        match self {
            Self::Verdict | Self::Drawn | Self::NotDrawn | Self::KnownCorrespondent => {
                Telling::Name
            }
            Self::RefusalWithheld | Self::AnswerWithheld => Telling::All,
            Self::Message
            | Self::ServerVersion
            | Self::WithoutClient
            | Self::NotKept
            | Self::Thresholds
            | Self::Evaluated
            | Self::NotEvaluated
            | Self::Missed
            | Self::Restored => Telling::Nothing,
        }
    }
}

impl Report {
    /// The number of `what`, of all the weeks and names.
    pub fn count(&self, what: Counted) -> u64 {
        let counts = self.counts.iter();
        let counts = counts.filter(|count| count.what == what.name());
        counts.map(|count| count.count).sum()
    }

    /// Has it say nothing of what the filter decided in the weeks for which
    /// `is_hidden`.
    fn hide(&mut self, is_hidden: impl Fn(i64) -> bool) {
        self.weeks.retain(|week| !is_hidden(week.week_unix_ms));
        let mut sums = BTreeMap::<(i64, String, String), u64>::new();
        for mut count in std::mem::take(&mut self.counts) {
            if is_hidden(count.week_unix_ms) {
                let mut all = Counted::ALL.iter();
                match all
                    .find(|what| what.name() == count.what)
                    .map(|what| what.telling())
                {
                    Some(Telling::Nothing) => {}
                    Some(Telling::Name) => count.name.clear(),
                    Some(Telling::All) | None => continue,
                }
            }
            let of = (count.week_unix_ms, count.what, count.name);
            *sums.entry(of).or_default() += count.count;
        }
        let counts = sums.into_iter();
        let counts = counts.map(|((week_unix_ms, what, name), count)| Count {
            week_unix_ms,
            what,
            name,
            count,
        });
        self.counts = counts.collect();
        let mut alike = BTreeMap::<(i64, bool, bool, Option<String>), u64>::new();
        for some in std::mem::take(&mut self.sample) {
            let is_shown = !is_hidden(some.week_unix_ms);
            let of = (
                some.week_unix_ms,
                is_shown && some.is_caught,
                is_shown && some.is_inboxed,
                some.label,
            );
            *alike.entry(of).or_default() += some.count;
        }
        self.sample = sample_of(alike);
    }

    /// The report without what the filter decided and what the labels show of it,
    /// for whoever asks how the mode stands.
    #[must_use]
    pub fn without_outcomes(mut self) -> Self {
        self.hide(|_| true);
        self
    }
}

/// The messages of a sample by week, by whether they are caught and reach an
/// Inbox, and by label.
fn sample_of(alike: BTreeMap<(i64, bool, bool, Option<String>), u64>) -> Vec<SampleCount> {
    let alike = alike.into_iter().map(|(of, count)| SampleCount {
        week_unix_ms: of.0,
        is_caught: of.1,
        is_inboxed: of.2,
        label: of.3,
        count,
    });
    alike.collect()
}

/// The first format of a report. It never changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ReportV1 {
    first_at_unix_ms: Option<i64>,
    last_at_unix_ms: Option<i64>,
    is_lost: bool,
    counts: Vec<Count>,
    sample: Vec<SampleCount>,
    weeks: Vec<WeekLabels>,
}

const REPORT_V1: u8 = 1;

impl Report {
    fn from_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let report: ReportV1 = match bytes.split_first() {
            None => return Err(RecordError::Empty),
            Some((&REPORT_V1, report)) => decode_payload(report)?,
            Some((&format, _)) => return Err(RecordError::LaterFormat(format)),
        };
        Ok(Self {
            first_at_unix_ms: report.first_at_unix_ms,
            last_at_unix_ms: report.last_at_unix_ms,
            is_lost: report.is_lost,
            counts: report.counts,
            sample: report.sample,
            weeks: report.weeks,
            withheld: Vec::new(),
        })
    }
}

/// Keeps the report of the Shadow mode that ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepReport {
    ended_at_unix_ms: i64,
    report: ReportV1,
}

impl KeepReport {
    /// The op for `report`, of a mode that ends at `ended_at_unix_ms`.
    pub fn new(ended_at_unix_ms: i64, report: &Report) -> Self {
        Self {
            ended_at_unix_ms,
            report: ReportV1 {
                first_at_unix_ms: report.first_at_unix_ms,
                last_at_unix_ms: report.last_at_unix_ms,
                is_lost: report.is_lost,
                counts: report.counts.clone(),
                sample: report.sample.clone(),
                weeks: report.weeks.clone(),
            },
        }
    }

    pub(crate) fn golden_sample() -> Self {
        let week_unix_ms = 1_796_601_600_000;
        let report = Report {
            first_at_unix_ms: Some(1_796_688_000_000),
            last_at_unix_ms: Some(1_796_688_000_001),
            is_lost: false,
            counts: vec![Count {
                week_unix_ms,
                what: Counted::Message.name().to_owned(),
                name: String::new(),
                count: 2,
            }],
            sample: vec![SampleCount {
                week_unix_ms,
                is_caught: true,
                is_inboxed: false,
                label: Some(Label::Wanted.name().to_owned()),
                count: 1,
            }],
            weeks: vec![WeekLabels {
                week_unix_ms,
                inbox: 7,
                inbox_in_sample: 6,
                inbox_labeled: 5,
                missed: 1,
                undecided: 2,
                missed_at_most: 4,
                to_label: Some(3),
                caught: 9,
                caught_labeled: 8,
                false_positives: 10,
                known_false_positives: 11,
                from_list: 12,
                revised: 13,
                not_drawn: 14,
            }],
            withheld: Vec::new(),
        };
        Self::new(1_797_120_000_000, &report)
    }
}

/// Applies [`KeepReport`].
pub(crate) fn keep_report(kept: &KeepReport, tx: &Tx<'_>) -> Result<(), RejectionLogError> {
    tx.execute(
        "INSERT INTO spam_shadow_reports (ended_at, report) VALUES (?1, ?2)",
        (kept.ended_at_unix_ms, in_format(REPORT_V1, &kept.report)?),
    )?;
    Ok(())
}

/// What the Shadow mode that is on found so far, all of it: whoever labels gets
/// what [`tell`] gives. [`StoreError::NoShadowSample`] when none is on.
pub async fn report(store: &Store) -> Result<Report, StoreError> {
    Ok(read(store).await?.0)
}

/// What the Shadow mode that is on found so far, for whoever labels, at
/// `now_unix_ms`.
///
/// The numbers of a week tell what the filter decided of the messages behind them,
/// so a week [waits](Waits) for its end and for the queue. What is told counts as
/// shown for each message of its week: a label that changes afterwards is counted
/// as such.
pub async fn tell(store: &Store, now_unix_ms: i64) -> Result<Report, StoreError> {
    let over_before = over_before(now_unix_ms);
    mark(store, over_before).await?;
    tell_marked(store, over_before).await
}

/// [`tell`], once the weeks before `over_before` are marked. One with a message
/// that came since waits.
pub(super) async fn tell_marked(store: &Store, over_before: i64) -> Result<Report, StoreError> {
    let (mut report, untold) = read(store).await?;
    let weeks = report.weeks.iter().filter_map(|week| {
        let week_unix_ms = week.week_unix_ms;
        let untold = untold.get(&week_unix_ms).copied().unwrap_or_default();
        let waits = waits(week_unix_ms, over_before, untold)?;
        Some(WithheldWeek {
            week_unix_ms,
            waits,
        })
    });
    let withheld: Vec<_> = weeks.collect();
    report.hide(|week| withheld.iter().any(|one| one.week_unix_ms == week));
    report.withheld = withheld;
    Ok(report)
}

async fn read(store: &Store) -> Result<(Report, BTreeMap<i64, Untold>), StoreError> {
    let read = store.read(DatabaseName::Shadow, |connection| {
        // All of one moment: a copy that comes meanwhile is in none of it.
        let read = connection.unchecked_transaction()?;
        let mut select = read
            .prepare("SELECT first_at, last_at, rest_limit, caught_limit FROM spam_shadow_state")?;
        let mut rows = select.query([])?;
        let (first, last, limits) = match rows.next()? {
            Some(row) => (
                Some(row.get(0)?),
                Some(row.get(1)?),
                [row.get(2)?, row.get(3)?],
            ),
            None => (None, None, [i64::MAX; 2]),
        };
        let mut select = read.prepare(
            "SELECT week, what, name, count FROM spam_shadow_counts ORDER BY week, what, name",
        )?;
        let mut rows = select.query([])?;
        let mut counts = Vec::new();
        while let Some(row) = rows.next()? {
            counts.push(Count {
                week_unix_ms: row.get(0)?,
                what: row.get(1)?,
                name: row.get(2)?,
                count: row.get::<_, i64>(3)?.cast_unsigned(),
            });
        }
        let mut select = read.prepare(
            "SELECT at, is_caught, is_inboxed, label, draw, is_known, is_opened, label_from,
                    is_revised, is_told
             FROM spam_shadow_messages",
        )?;
        let mut rows = select.query([])?;
        let queue = Queue::of(limits);
        let mut untold = BTreeMap::<i64, Untold>::new();
        let mut by_week = BTreeMap::<i64, Vec<Row>>::new();
        let mut alike = BTreeMap::<(i64, bool, bool, Option<String>), u64>::new();
        while let Some(row) = rows.next()? {
            let of: (_, _, _, Option<String>) =
                (week_of(row.get(0)?), row.get(1)?, row.get(2)?, row.get(3)?);
            let draw = row.get(4)?;
            let week = untold.entry(of.0).or_default();
            week.is_queued |= of.3.is_none() && queue.has(of.1, draw);
            week.is_unmarked |= !row.get::<_, bool>(9)?;
            by_week.entry(of.0).or_default().push(Row {
                draw,
                kind: Kind::of(of.1, of.2),
                is_known: row.get(5)?,
                label: of.3.as_deref().and_then(Label::from_name),
                is_opened: row.get(6)?,
                is_from_list: row.get::<_, Option<String>>(7)?.as_deref() == Some(FROM_LIST),
                is_revised: row.get(8)?,
            });
            *alike.entry(of).or_default() += 1;
        }
        let report = Report {
            first_at_unix_ms: first,
            last_at_unix_ms: last,
            is_lost: false,
            weeks: weeks(&by_week, &counts, limits),
            counts,
            sample: sample_of(alike),
            withheld: Vec::new(),
        };
        Ok((report, untold))
    });
    read.await
}

/// The reports of the modes that ended, the last one first, with when each did.
/// One this build cannot read says why.
pub async fn reports(store: &Store) -> Result<Vec<(i64, Result<Report, RecordError>)>, StoreError> {
    let read = store.read(DatabaseName::Global, |connection| {
        let mut select = connection
            .prepare("SELECT ended_at, report FROM spam_shadow_reports ORDER BY ended_at DESC")?;
        let mut rows = select.query([])?;
        let mut reports = Vec::new();
        while let Some(row) = rows.next()? {
            reports.push((row.get(0)?, row.get::<_, Vec<u8>>(1)?));
        }
        Ok(reports)
    });
    let reports = read.await?.into_iter();
    let reports = reports.map(|(ended, report)| (ended, Report::from_bytes(&report)));
    Ok(reports.collect())
}

/// What [`end`] did.
#[derive(Debug)]
pub struct Ended {
    /// The report that was kept.
    pub report: Report,
    /// Why files of the sample are left, if any is: nothing opens them, and the
    /// next start removes them.
    pub files_left: Option<StoreError>,
}

/// Ends Shadow mode at `at_unix_ms`: keeps its report, and destroys the sample
/// with the labels. The report is committed with `batch`, which has what the
/// caller has to say of it, or nothing is.
///
/// A sample that cannot be read has the mode go on, unless `may_be_lost`: the
/// report then says that nothing is known. [`StoreError::NoShadowSample`] when
/// the mode is not on.
pub async fn end(
    store: &Store,
    mut batch: Batch,
    at_unix_ms: i64,
    may_be_lost: bool,
) -> Result<Ended, StoreError> {
    let ending = store.stop_shadow().await?;
    let report = match report(store).await {
        Err(_) if may_be_lost => Report {
            is_lost: true,
            ..Report::default()
        },
        report => report?,
    };
    let kept = KeepReport::new(at_unix_ms, &report);
    batch.push::<SpamFamily>(SpamOp::KeepShadowReport(kept));
    let ended = store.end_shadow(ending, batch).await?;
    Ok(Ended {
        report,
        files_left: ended.files_left,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_comes_back_as_it_was_kept() {
        let kept = KeepReport::golden_sample().report;
        let row = in_format(REPORT_V1, &kept).expect("encoded");
        let read = Report::from_bytes(&row).expect("understood");
        assert_eq!(KeepReport::new(0, &read).report, kept);
        let later = Report::from_bytes(&[REPORT_V1 + 1]);
        assert!(matches!(later, Err(RecordError::LaterFormat(_))));
    }
}
