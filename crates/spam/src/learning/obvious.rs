//! Whether a message is spam that nobody has to say is.
//!
//! It is a pure rule over the state of the message and its verdict. What the account
//! knows of the author, and the bounds, are for its caller.

use tabellarius_store::{JudgedCopy, Keyword, MailboxRole};
use tabellarius_types::limits::SPAM_OBVIOUS_POINTS_MIN;

use crate::decision::Decision;
use crate::layer::AccountLayer;
use crate::record::VerdictRecord;
use crate::score::Score;
use crate::standing::Standing;
use crate::statistics::AccountStatistics;

use super::kept::has;
use super::layer::Votes;

/// The layers that say what was learned. A filter that taught itself by them would
/// be sure of anything in the end.
const LEARNED: [&str; 2] = [AccountStatistics::NAME, Votes::NAME];

/// Whether the message `copy`, of which the filter said `record` when it came, is
/// surely spam: the layers that learn nothing are sure of it, it is still in Junk and
/// nowhere else, nothing says that somebody wants it, and its author was nobody the
/// account knew.
pub(crate) fn is_obvious(copy: &JudgedCopy, record: &VerdictRecord) -> bool {
    let is_in_junk_alone =
        matches!(&*copy.places, [place] if place.role == Some(MailboxRole::Junk));
    let is_wanted = [Keyword::ANSWERED, Keyword::FLAGGED, Keyword::NOT_JUNK];
    let is_sure = record.signals_left_out == 0
        && record.score_without(&LEARNED) >= Score::points(SPAM_OBVIOUS_POINTS_MIN);
    let is_of_a_stranger = matches!(
        record.standing,
        Some(Standing::NotKnown | Standing::NoAuthor)
    );
    record.decision == Decision::Junk
        && is_sure
        && is_in_junk_alone
        && !is_wanted.iter().any(|keyword| has(copy, keyword))
        && is_of_a_stranger
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

    use super::*;
    use crate::author::{AlignedBy, AuthorProof};
    use crate::learning::kept::tests::{copy_in, record};

    fn surely_spam() -> VerdictRecord {
        VerdictRecord {
            decision: Decision::Junk,
            ..record(&[("content", SPAM_OBVIOUS_POINTS_MIN)])
        }
    }

    /// Given each condition, when it alone fails, then the message is not learned.
    #[test]
    fn each_condition_alone_keeps_a_message_from_being_learned() {
        let (junk, inbox) = (Some(MailboxRole::Junk), Some(MailboxRole::Inbox));
        let there = copy_in(&[junk], &[]);
        assert!(is_obvious(&there, &surely_spam()));
        // Read, or marked for deletion, it is as sure.
        assert!(is_obvious(
            &copy_in(&[junk], &[Keyword::SEEN, Keyword::JUNK]),
            &surely_spam()
        ));

        for places in [&[junk, inbox][..], &[junk, None], &[inbox], &[]] {
            assert!(!is_obvious(&copy_in(places, &[]), &surely_spam()));
        }
        for keyword in [Keyword::ANSWERED, Keyword::FLAGGED, Keyword::NOT_JUNK] {
            assert!(!is_obvious(&copy_in(&[junk], &[keyword]), &surely_spam()));
        }
        let changes: [fn(&mut VerdictRecord); 7] = [
            |it| it.decision = Decision::Inbox,
            |it| it.signals_left_out = 1,
            |it| {
                it.layers[0].score = Score::points(SPAM_OBVIOUS_POINTS_MIN) + Score::hundredths(-1)
            },
            |it| it.standing = None,
            |it| it.standing = Some(Standing::Known(AuthorProof::NotAligned)),
            |it| it.standing = Some(Standing::Known(AuthorProof::Undetermined)),
            |it| it.standing = Some(Standing::Known(AuthorProof::Aligned(AlignedBy::Spf))),
        ];
        for change in changes {
            let mut changed = surely_spam();
            change(&mut changed);
            changed.score = changed.layers.iter().map(|layer| layer.score).sum();
            assert!(!is_obvious(&there, &changed));
        }
    }

    /// Given any verdict, when the points of what was learned change, then whether it
    /// is obvious does not: the filter cannot teach itself.
    #[test]
    fn what_was_learned_changes_nothing() {
        let there = copy_in(&[Some(MailboxRole::Junk)], &[]);
        for others in SPAM_JUNK_THRESHOLD_DEFAULT..2 * SPAM_OBVIOUS_POINTS_MIN {
            for learned in [-20, -5, 0, 5, 20] {
                for layer in LEARNED {
                    let judged = VerdictRecord {
                        decision: Decision::Junk,
                        ..record(&[("content", others), (layer, learned)])
                    };
                    let expected = others >= SPAM_OBVIOUS_POINTS_MIN;
                    assert_eq!(is_obvious(&there, &judged), expected, "{others} {learned}");
                }
            }
        }
    }
}
