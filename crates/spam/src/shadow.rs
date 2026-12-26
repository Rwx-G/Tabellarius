//! Shadow mode (FR-35): what is counted of the copies it judges, the sample that
//! is kept to be labeled, and the report that stays when it ends.
//!
//! All but the reports is in the sample of the store, under its own key
//! ([`begin`]), and goes with it. A copy that is judged is given to [`keep`]: it is
//! counted, whatever becomes of its message. Those that are not are counted by
//! [`MissedCopies`].
//!
//! # A fair draw
//!
//! Each message gets a number at random. When there is no more room the highest
//! number leaves, and no higher one comes in afterwards: what is kept is an even
//! draw of all that came, from the first day to the last. The messages that
//! would go to Junk or be refused are drawn apart from the rest, and either kind
//! uses the room the other leaves. Two messages are not drawn: one that is too
//! long, which never comes in, and one that is labeled, which never leaves.

mod age;
mod bound;
mod keep;
mod labeling;
mod missed;
mod proof;
mod report;
mod sample;
mod told;

pub use age::{Age, Now, begin, grow, span};
pub use keep::{Judged, Kept, NotKept, Outcome, Verdict, WithheldAnswer, keep};
pub use labeling::{
    Differences, LeftOfWeek, Relabel, Unlabeled, WeekLeft, differences, label, label_all,
    left_of_week, next_to_label, opened, progress, told, weeks_left,
};
pub use missed::{Missed, MissedCopies};
pub use proof::{Condition, Kind, Progress, Proof, Shown, WeekLabels};
pub use report::{
    Count, Counted, Ended, Report, SampleCount, WithheldWeek, end, report, reports, tell,
};
pub use sample::{Label, Sampled, SampledMessage, SampledVerdict, message, sample, text};
pub use told::Waits;

pub(crate) use report::{KeepReport, keep_report};

/// The table of the counts.
pub(crate) const COUNTS: &str = "spam_shadow_counts";
/// The table of the messages.
pub(crate) const MESSAGES: &str = "spam_shadow_messages";
/// The table of what is known of the whole.
pub(crate) const STATE: &str = "spam_shadow_state";
/// The table of the reports.
pub(crate) const REPORTS: &str = "spam_shadow_reports";

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

/// When the week of `at_unix_ms` began: its Monday, at midnight UTC.
fn week_of(at_unix_ms: i64) -> i64 {
    // The first day of 1970 was a Thursday.
    let days = at_unix_ms.div_euclid(DAY_MS);
    (days - (days + 3).rem_euclid(7)) * DAY_MS
}

#[cfg(test)]
#[path = "shadow_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "shadow/labeling_tests.rs"]
mod labeling_tests;
