//! Whether the User kept a message, by what they did with it since.
//!
//! It is a pure rule over the state of the message, so that whoever reads it can
//! tell what a message teaches. The bounds are those of its caller.

use tabellarius_store::{JudgedCopy, Keyword, MailboxRole, Place, PlaceKind};

use crate::decision::Decision;
use crate::record::VerdictRecord;

/// What shows that the User wants a message, the surest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Act {
    /// They answered it.
    Answered,
    /// They flagged it.
    Flagged,
    /// They read it and put it in a Mailbox of their own.
    Filed,
    /// They read it, and it is still where mail is kept.
    Read,
}

/// Whether the User made this Mailbox to keep mail in.
fn is_of_the_user(place: &Place) -> bool {
    place.role.is_none() && place.kind == PlaceKind::Kept
}

pub(super) fn has(copy: &JudgedCopy, keyword: &Keyword) -> bool {
    copy.keywords.iter().any(|known| known == keyword.as_str())
}

/// What the User did that shows they want the message `copy`, of which the filter said
/// `record` when it came: the surest there is.
///
/// Nothing counts when it was in Junk at first, when it is in Junk or in Trash, or when
/// it is about to be expunged, nor when its keyword says it is spam: clients set that
/// one by themselves too, so it teaches nothing, but the message was not surely kept.
/// Reading is a weak sign: it counts for a message that
/// was far from Junk.
pub(crate) fn act(copy: &JudgedCopy, record: &VerdictRecord) -> Option<Act> {
    let is_discarded = |place: &Place| matches!(place.kind, PlaceKind::Trash | PlaceKind::Junk);
    if record.decision != Decision::Inbox
        || copy.places.iter().any(is_discarded)
        || has(copy, &Keyword::JUNK)
    {
        return None;
    }
    let mut kept = copy
        .places
        .iter()
        .filter(|place| !place.is_deleted)
        .peekable();
    kept.peek()?;
    if has(copy, &Keyword::ANSWERED) {
        return Some(Act::Answered);
    }
    if has(copy, &Keyword::FLAGGED) {
        return Some(Act::Flagged);
    }
    if !has(copy, &Keyword::SEEN) {
        return None;
    }
    let mut is_left = false;
    for place in kept {
        if is_of_the_user(place) {
            return Some(Act::Filed);
        }
        is_left |= matches!(place.role, Some(MailboxRole::Inbox | MailboxRole::Archive));
    }
    let is_far_from_junk = record.score + record.score < record.thresholds.junk;
    (is_left && is_far_from_junk).then_some(Act::Read)
}

#[cfg(test)]
pub(super) mod tests {
    use std::num::NonZeroU64;

    use tabellarius_store::MailboxName;
    use tabellarius_types::id::{AllocatedId, MailboxId, MessageId};
    use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

    use super::*;
    use crate::author::AuthorProof;
    use crate::decision::Thresholds;
    use crate::facts::Facts;
    use crate::findings::JudgedLayer;
    use crate::score::Score;
    use crate::standing::Standing;

    /// A message that is in Mailboxes with these roles.
    pub(in crate::learning) fn copy_in(
        roles: &[Option<MailboxRole>],
        keywords: &[Keyword],
    ) -> JudgedCopy {
        let places = (1..).zip(roles).map(|(number, &role)| Place {
            mailbox: MailboxId::from_allocated(NonZeroU64::new(number).expect("not zero")),
            role,
            name: MailboxName::parse(&format!("Mailbox {number}")).expect("a name"),
            kind: match role {
                Some(MailboxRole::Junk) => PlaceKind::Junk,
                Some(MailboxRole::Trash) => PlaceKind::Trash,
                _ => PlaceKind::Kept,
            },
            is_deleted: false,
        });
        JudgedCopy {
            id: MessageId::from_allocated(NonZeroU64::MIN),
            size: 1,
            from: None,
            places: places.collect(),
            keywords: keywords.iter().map(|it| it.as_str().to_owned()).collect(),
            verdict: None,
        }
    }

    /// A message for the Inbox to which these layers gave these points.
    pub(in crate::learning) fn record(layers: &[(&str, i32)]) -> VerdictRecord {
        let layers = layers.iter().map(|&(name, points)| JudgedLayer {
            name: name.to_owned(),
            not_evaluated: None,
            score: Score::points(points),
        });
        let layers: Vec<_> = layers.collect();
        VerdictRecord {
            score: layers.iter().map(|layer| layer.score).sum(),
            thresholds: Thresholds::default(),
            decision: Decision::Inbox,
            withheld: None,
            is_protected: false,
            layers,
            signals: Vec::new(),
            signals_left_out: 0,
            withheld_deferral: false,
            authentication: Vec::new(),
            standing: Some(Standing::NotKnown),
            facts: Facts::new(),
            author_proof: AuthorProof::Undetermined,
        }
    }

    const INBOX: Option<MailboxRole> = Some(MailboxRole::Inbox);

    #[test]
    fn the_surest_sign_counts() {
        let of = |roles: &[_], keywords: &[_]| act(&copy_in(roles, keywords), &record(&[]));
        let (seen, answered) = (Keyword::SEEN, Keyword::ANSWERED);
        let all = [seen.clone(), Keyword::FLAGGED, answered.clone()];
        assert_eq!(of(&[INBOX], &all), Some(Act::Answered));
        assert_eq!(of(&[INBOX, None], &all[..2]), Some(Act::Flagged));
        assert_eq!(of(&[INBOX, None], &all[..1]), Some(Act::Filed));
        for role in [MailboxRole::Inbox, MailboxRole::Archive] {
            assert_eq!(of(&[Some(role)], &all[..1]), Some(Act::Read));
        }
        for role in [MailboxRole::Sent, MailboxRole::Drafts] {
            assert_eq!(of(&[Some(role)], &all[..1]), None);
        }
        // A rule files it, and nobody reads it.
        assert_eq!(of(&[None], &[]), None);
        assert_eq!(of(&[INBOX], &[answered, Keyword::JUNK]), None);
    }

    #[test]
    fn what_is_discarded_or_was_junk_was_not_kept() {
        let all = [Keyword::SEEN, Keyword::FLAGGED, Keyword::ANSWERED];
        for role in [MailboxRole::Junk, MailboxRole::Trash] {
            assert_eq!(
                act(&copy_in(&[INBOX, Some(role)], &all), &record(&[])),
                None
            );
        }
        let mut marked = copy_in(&[INBOX], &all);
        marked.places[0].is_deleted = true;
        assert_eq!(act(&marked, &record(&[])), None);
        let judged = VerdictRecord {
            decision: Decision::Junk,
            ..record(&[])
        };
        assert_eq!(act(&copy_in(&[INBOX], &all), &judged), None);
        // One that clients made for spam.
        let mut in_spam = copy_in(&[None], &all[..1]);
        in_spam.places[0].kind = PlaceKind::JunkByName;
        assert_eq!(act(&in_spam, &record(&[])), None);
    }

    /// Reading counts below half of the threshold, and the other signs do whatever the
    /// score.
    #[test]
    fn reading_is_a_weak_sign() {
        for points in 0..SPAM_JUNK_THRESHOLD_DEFAULT {
            let judged = record(&[("content", points)]);
            let read = act(&copy_in(&[INBOX], &[Keyword::SEEN]), &judged);
            let is_far = 2 * points < SPAM_JUNK_THRESHOLD_DEFAULT;
            assert_eq!(read, is_far.then_some(Act::Read), "{points}");
            let answered = act(&copy_in(&[INBOX], &[Keyword::ANSWERED]), &judged);
            assert_eq!(answered, Some(Act::Answered));
        }
    }
}
