//! The decision, without anything it was made from: the same input gives the
//! same answer.

use tabellarius_types::limits::{SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_REFUSAL_THRESHOLD_DEFAULT};

use crate::findings::{ServerFindings, Withheld};
use crate::refusal::RefusalReason;
use crate::score::Score;

/// From which score a message is filed in Junk, and refused. A score at a
/// threshold passes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    /// The one of the accounts.
    pub junk: Score,
    /// The one of the server.
    pub refusal: Score,
}

/// Those of a server nobody configured.
impl Default for Thresholds {
    fn default() -> Self {
        Self {
            junk: Score::points(SPAM_JUNK_THRESHOLD_DEFAULT),
            refusal: Score::points(SPAM_REFUSAL_THRESHOLD_DEFAULT),
        }
    }
}

/// Where the copy of an account goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    /// To the Inbox.
    Inbox,
    /// To Junk.
    Junk,
}

impl Decision {
    /// Every one of them.
    pub const ALL: [Self; 2] = [Self::Inbox, Self::Junk];

    /// Its name in the records, the metrics and the commands, which never
    /// changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Junk => "junk",
        }
    }
}

/// Why a message with these findings is refused, if it is: for a hard signal,
/// or for the score of the server layers.
pub(crate) fn refusal(findings: &ServerFindings, threshold: Score) -> Option<RefusalReason> {
    if let Some(signal) = findings.hard {
        return Some(RefusalReason::Hard(signal));
    }
    (findings.score() >= threshold).then_some(RefusalReason::ScoreTooHigh)
}

/// What the copy of an account is filed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Filing {
    /// Junk, whoever sent the message.
    Junk,
    /// Junk, unless the account protects the message.
    JunkUnlessProtected,
    /// The Inbox.
    Inbox,
}

/// Where a copy with these findings goes. `score` is that of all the layers.
pub(crate) fn filing(
    withheld: Option<&Withheld>,
    files_to_junk: bool,
    score: Score,
    threshold: Score,
) -> Filing {
    let withheld_for_the_score = withheld.map(|withheld| withheld.is_for_the_score);
    if files_to_junk || withheld_for_the_score == Some(false) {
        Filing::Junk
    } else if withheld_for_the_score == Some(true) || score >= threshold {
        Filing::JunkUnlessProtected
    } else {
        Filing::Inbox
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::ServerReport;
    use crate::refusal::HardSignal;

    fn findings(report: ServerReport) -> ServerFindings {
        let mut findings = ServerFindings::default();
        findings.add("a", Ok(report));
        findings
    }

    #[test]
    fn a_message_is_refused_from_the_threshold_on() {
        let threshold = Score::points(15);
        let scored = |hundredths| {
            let score = Score::hundredths(hundredths);
            findings(ServerReport::new().signal("s", score, None))
        };
        assert_eq!(refusal(&scored(1_499), threshold), None);
        for hundredths in [1_500, 1_501, 9_000] {
            let refused = refusal(&scored(hundredths), threshold);
            assert_eq!(refused, Some(RefusalReason::ScoreTooHigh));
        }
    }

    #[test]
    fn a_hard_signal_refuses_whatever_the_score() {
        for &signal in HardSignal::ALL {
            let report = ServerReport::new().refuse(signal, None);
            let trusted = findings(report.signal("s", Score::points(-50), None));
            let refused = refusal(&trusted, Score::points(15));
            assert_eq!(refused, Some(RefusalReason::Hard(signal)));
        }
    }

    #[test]
    fn a_copy_is_filed_by_what_weighs_the_most() {
        let (low, high) = (Score::hundredths(599), Score::points(6));
        let withheld = |is_for_the_score| {
            Some(Withheld {
                reason: "r".to_owned(),
                is_for_the_score,
                is_protected: false,
            })
        };
        for (withheld, files_to_junk, score, expected) in [
            (None, false, low, Filing::Inbox),
            (None, false, high, Filing::JunkUnlessProtected),
            (None, true, low, Filing::Junk),
            (None, true, high, Filing::Junk),
            (withheld(true), false, low, Filing::JunkUnlessProtected),
            (withheld(true), true, low, Filing::Junk),
            (withheld(false), false, low, Filing::Junk),
            (withheld(false), false, high, Filing::Junk),
        ] {
            let filed = filing(withheld.as_ref(), files_to_junk, score, high);
            assert_eq!(filed, expected, "{withheld:?} {files_to_junk} {score}");
        }
    }
}
