//! What is counted, and the report that stays when Shadow mode ends.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tabellarius_store::{Batch, DatabaseName, Store, StoreError, Tx, decode_payload};

use super::sample::Label;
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
}

impl Report {
    /// The number of `what`, of all the weeks and names.
    pub fn count(&self, what: Counted) -> u64 {
        let counts = self.counts.iter();
        let counts = counts.filter(|count| count.what == what.name());
        counts.map(|count| count.count).sum()
    }

    /// The messages of the sample that have a label.
    pub fn labeled(&self) -> u64 {
        let counts = self.sample.iter();
        let counts = counts.filter(|count| count.label.is_some());
        counts.map(|count| count.count).sum()
    }
}

/// The first format of a report. It never changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ReportV1 {
    first_at_unix_ms: Option<i64>,
    last_at_unix_ms: Option<i64>,
    is_lost: bool,
    counts: Vec<Count>,
    sample: Vec<SampleCount>,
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

/// What the Shadow mode that is on found so far.
/// [`StoreError::NoShadowSample`] when none is.
pub async fn report(store: &Store) -> Result<Report, StoreError> {
    let read = store.read(DatabaseName::Shadow, |connection| {
        // All of one moment: a copy that comes meanwhile is in none of it.
        let read = connection.unchecked_transaction()?;
        let mut select = read.prepare("SELECT first_at, last_at FROM spam_shadow_state")?;
        let mut rows = select.query([])?;
        let (first, last) = match rows.next()? {
            Some(row) => (Some(row.get(0)?), Some(row.get(1)?)),
            None => (None, None),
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
        let mut select =
            read.prepare("SELECT at, is_caught, is_inboxed, label FROM spam_shadow_messages")?;
        let mut rows = select.query([])?;
        let mut alike = BTreeMap::<(i64, bool, bool, Option<String>), u64>::new();
        while let Some(row) = rows.next()? {
            let of = (week_of(row.get(0)?), row.get(1)?, row.get(2)?, row.get(3)?);
            *alike.entry(of).or_default() += 1;
        }
        let sample = alike.into_iter().map(|(of, count)| SampleCount {
            week_unix_ms: of.0,
            is_caught: of.1,
            is_inboxed: of.2,
            label: of.3,
            count,
        });
        Ok(Report {
            first_at_unix_ms: first,
            last_at_unix_ms: last,
            is_lost: false,
            counts,
            sample: sample.collect(),
        })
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
