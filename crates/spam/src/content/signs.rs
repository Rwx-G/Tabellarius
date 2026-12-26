//! What the content of a message may be marked for, and the points of each mark.

use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

use crate::findings::{ServerReport, Signal};
use crate::ordinary;
use crate::score::Score;

/// Signs that say the same of a message: together they have no more points than
/// the cap of their group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Group {
    /// Its links lead to a domain a service lists.
    Listed,
    /// Its links are not what they seem.
    Links,
    /// It holds a text for the filters.
    Hidden,
    /// It says all in its pictures.
    Shape,
    /// It was sent to many who cannot leave the list.
    Bulk,
    /// Its author wrote more than is read.
    Unread,
}

impl Group {
    pub(super) const ALL: [Self; 6] = [
        Self::Listed,
        Self::Links,
        Self::Hidden,
        Self::Shape,
        Self::Bulk,
        Self::Unread,
    ];

    /// The most points of the group, and the signal that takes the others away.
    pub(super) const fn cap(self) -> (Score, &'static str) {
        let (hundredths, name) = match self {
            Self::Listed => (650, "listed-capped"),
            Self::Links => (500, "links-capped"),
            Self::Hidden => (500, "hidden-capped"),
            Self::Shape => (300, "shape-capped"),
            Self::Bulk => (150, "bulk-capped"),
            Self::Unread => (100, "unread-capped"),
        };
        (Score::hundredths(hundredths), name)
    }
}

/// The most points the content of a message has: it refuses none by itself.
pub(super) const CAP: Score = Score::points(12);

/// The signal that takes away what is beyond [`CAP`].
const CAPPED: &str = "content-capped";

/// The most points of the shape of a message and of how it was sent: both say
/// that it is an advertisement.
pub(super) const CAP_OF_ADVERTISING: Score = Score::points(3);

/// The signal that takes away what is beyond it.
const ADVERTISING_CAPPED: &str = "advertising-capped";

/// The most points of all signs but those of the lists, unless one of
/// [`DECEITS`] is there. Honest mail has any of the others, and nobody can list which
/// ones it has together: so they reach Junk in no number, nor with a missing proof of
/// the author.
///
/// The points an honest client has for how it is set up count in it, and those of
/// ordinary files ([`Found::shares_with`]): a small server without a name writes such
/// messages too, and people attach a page or a locked archive to them.
pub(super) const CAP_WITHOUT_DECEIT: Score = ordinary::MOST;

/// The signal that takes away what is beyond it.
const WITHOUT_DECEIT_CAPPED: &str = "without-deceit-capped";

/// The most points of a shape that anybody's holiday picture has: no link is in a
/// picture.
pub(super) const CAP_WITHOUT_LINK: Score = Score::points(1);

/// Something the content of a message has.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Sign {
    pub(super) name: &'static str,
    pub(super) group: Group,
    pub(super) points: Score,
}

/// Declares the signs with the list of them, which cannot miss one.
macro_rules! signs {
    ($($(#[$about:meta])* $sign:ident = $name:literal in $group:ident, $hundredths:literal;)*) => {
        $($(#[$about])* pub(super) const $sign: &Sign = &Sign {
            name: $name,
            group: Group::$group,
            points: Score::hundredths($hundredths),
        };)*

        /// Every one of them.
        #[cfg(test)]
        pub(super) const ALL: &[&Sign] = &[$($sign,)*];
    };
}

// First values: they are tuned on the corpora.
signs! {
    /// One service lists a domain.
    LISTED = "link-listed" in Listed, 400;
    /// Several list the same one.
    LISTED_BY_SEVERAL = "link-listed-by-several" in Listed, 650;
    /// Services that are in use did not say: this is no sign against the message.
    LISTS_SILENT = "link-lists-silent" in Listed, 0;
    /// A link shows the domain of the author, whom nothing proves, and leads
    /// elsewhere.
    SHOWS_THE_AUTHOR = "link-shows-the-author" in Links, 300;
    /// A link shows a domain and leads to another.
    SHOWS_ANOTHER = "link-shows-another" in Links, 250;
    /// The same in a message that is quoted: whoever quotes it did not write it.
    SHOWS_ANOTHER_IN_A_QUOTE = "link-shows-another-in-a-quote" in Links, 50;
    /// The same through the click counter of a newsletter.
    COUNTS_CLICKS = "link-counts-clicks" in Links, 0;
    /// The host is a number.
    TO_AN_ADDRESS = "link-to-an-address" in Links, 300;
    /// Something that may pass for the host stands before an `@`.
    BEFORE_AN_AT_SIGN = "link-with-a-user" in Links, 300;
    /// A word does, in a link to the site of the author: who wrote the address of a
    /// mailbox where that of the site goes.
    OWN_MAILBOX = "link-with-a-user-of-the-author" in Links, 300;
    /// The host is written so that it passes for another.
    IN_DISGUISE = "link-in-disguise" in Links, 250;
    /// A page, or a program, in the address itself.
    TO_DATA = "link-to-data" in Links, 300;
    /// It runs a script.
    TO_A_SCRIPT = "link-to-a-script" in Links, 100;
    /// Where it leads is not said.
    SHORTENED = "link-shortened" in Links, 100;
    /// The port is not that of the web.
    ODD_PORT = "link-odd-port" in Links, 50;
    /// More redirectors one in the other than are followed.
    TOO_DEEP = "link-too-deep" in Links, 150;
    /// More domains than are asked about.
    LEFT_OUT = "link-domains-left-out" in Links, 100;
    /// A text no reader sees.
    HIDDEN = "hidden-text" in Hidden, 350;
    /// A long one, or one that is not short and is longer than what shows.
    HIDDEN_MUCH = "hidden-text-much" in Hidden, 500;
    /// One that some may see.
    HIDDEN_PERHAPS = "hidden-text-perhaps" in Hidden, 175;
    /// A long one, likewise.
    HIDDEN_MUCH_PERHAPS = "hidden-text-much-perhaps" in Hidden, 250;
    /// Next to nothing shows before the end of what is read.
    BEHIND_FILLER = "content-behind-filler" in Hidden, 350;
    /// A long plain text that is not that of the page.
    PLAIN_TEXT_APART = "plain-text-apart" in Hidden, 150;
    /// One large picture stands for the text.
    LARGE_PICTURE = "picture-large" in Shape, 150;
    /// Several do.
    MANY_PICTURES = "pictures-many" in Shape, 150;
    /// Nearly all of the message is pictures.
    PICTURE_BYTES = "picture-bytes" in Shape, 150;
    /// None of them came with the message.
    REMOTE_PICTURES = "pictures-remote" in Shape, 100;
    /// It was sent to many, and has no way to leave.
    NO_UNSUBSCRIBE = "bulk-without-unsubscribe" in Bulk, 150;
    /// A sending platform sent it, which honest receipts come from as well.
    PLATFORM_ALONE = "platform-without-unsubscribe" in Bulk, 50;
    /// Its author wrote more than is read.
    NOT_READ = "content-not-read" in Unread, 100;
    /// This server had no memory to read all of it.
    NO_MEMORY = "content-without-memory" in Unread, 0;
}

/// What honest mail does not do by accident. That a link shows a name and leads to
/// another host is none: whoever sends a newsletter through a platform that counts
/// clicks does it, with the own name and with those of others.
pub(super) const DECEITS: &[&Sign] = &[
    TO_AN_ADDRESS,
    BEFORE_AN_AT_SIGN,
    IN_DISGUISE,
    TO_DATA,
    HIDDEN_MUCH,
    BEHIND_FILLER,
];

// The bound of the client and the files costs a message that deceives nothing it
// needs to be in Junk.
const _: () = {
    let mut at = 0;
    while at < DECEITS.len() {
        let together = DECEITS[at].points.in_hundredths() + ordinary::MOST.in_hundredths();
        assert!(together >= Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths());
        at += 1;
    }
};

/// The points `signals`, those of a content, have for signs of honest mail: none beside
/// one of [`DECEITS`], and not those of the lists.
pub(super) fn of_honest_mail<'s>(signals: impl Iterator<Item = &'s Signal> + Clone) -> Score {
    let is_deceit = |signal: &Signal| DECEITS.iter().any(|sign| signal.name == sign.name);
    if signals.clone().any(is_deceit) {
        return Score::ZERO;
    }
    let of_the_lists = [LISTED.name, LISTED_BY_SEVERAL.name, Group::Listed.cap().1];
    let others = signals.filter(|signal| !of_the_lists.contains(&&*signal.name));
    let points: Score = others.map(|signal| signal.score).sum();
    points.max(Score::ZERO)
}

/// The signs of one message.
pub(super) struct Found {
    signs: Vec<(&'static Sign, Option<String>)>,
    shape_cap: Score,
    listed_cap: Score,
    cap_without_deceit: Score,
}

impl Found {
    pub(super) fn new() -> Self {
        Self {
            signs: Vec::new(),
            shape_cap: Group::Shape.cap().0,
            listed_cap: Group::Listed.cap().0,
            cap_without_deceit: CAP_WITHOUT_DECEIT,
        }
    }

    /// Adds `sign`, which counts once however often it is found: the first
    /// `detail` stays.
    pub(super) fn add(&mut self, sign: &'static Sign, detail: Option<String>) {
        if !self.has(sign) {
            self.signs.push((sign, detail));
        }
    }

    pub(super) fn has(&self, sign: &Sign) -> bool {
        self.signs.iter().any(|(known, _)| *known == sign)
    }

    /// The names of the signs there are.
    pub(super) fn names(&self) -> impl Iterator<Item = &'static str> {
        self.signs.iter().map(|(sign, _)| sign.name)
    }

    /// The points of `group`, before its cap.
    pub(super) fn points(&self, group: Group) -> Score {
        let signs = self.signs.iter();
        let of_group = signs.filter(|(sign, _)| sign.group == group);
        of_group.map(|(sign, _)| sign.points).sum()
    }

    /// Caps the shape at that of a message whose pictures have no link.
    pub(super) fn has_no_linked_picture(&mut self) {
        self.shape_cap = CAP_WITHOUT_LINK;
    }

    /// Has the signs of honest mail share their cap with those of the first round,
    /// which took so many points of it.
    pub(super) fn shares_with(&mut self, taken: Score) {
        let left = CAP_WITHOUT_DECEIT.in_hundredths() - taken.in_hundredths();
        self.cap_without_deceit = Score::hundredths(left.max(0));
    }

    /// Has a listing give only what it has beyond `counted`, the points another layer
    /// gave for the same one.
    pub(super) fn has_counted(&mut self, counted: Score) {
        let points = self.points(Group::Listed).in_hundredths();
        self.listed_cap = Score::hundredths((points - counted.in_hundredths()).max(0));
    }

    fn deceives(&self) -> bool {
        DECEITS.iter().any(|sign| self.has(sign))
    }

    /// What the layer finds. A cap shows as a signal below zero, so that the
    /// points of the signals add up to the score.
    pub(super) fn report(self) -> ServerReport {
        let below = |points: Score, cap: Score| {
            Score::hundredths((cap.in_hundredths() - points.in_hundredths()).min(0))
        };
        let mut caps = Vec::new();
        let mut listed = Score::ZERO;
        let mut others = Score::ZERO;
        let mut advertising = Score::ZERO;
        for group in Group::ALL {
            let (cap, name) = group.cap();
            let cap = match group {
                Group::Shape => self.shape_cap,
                Group::Listed => self.listed_cap.min(cap),
                _ => cap,
            };
            let points = self.points(group);
            let beyond = below(points, cap);
            caps.push((name, beyond));
            match group {
                Group::Listed => listed = points + beyond,
                Group::Shape | Group::Bulk => advertising = advertising + points + beyond,
                Group::Links | Group::Hidden | Group::Unread => others = others + points + beyond,
            }
        }
        let beyond = below(advertising, CAP_OF_ADVERTISING);
        others = others + advertising + beyond;
        caps.push((ADVERTISING_CAPPED, beyond));
        if !self.deceives() {
            let beyond = below(others, self.cap_without_deceit);
            others = others + beyond;
            caps.push((WITHOUT_DECEIT_CAPPED, beyond));
        }
        caps.push((CAPPED, below(listed + others, CAP)));
        let report = self.signs.iter();
        let report = report.fold(ServerReport::new(), |report, (sign, detail)| {
            report.signal(sign.name, sign.points, detail.as_deref())
        });
        let caps = caps
            .into_iter()
            .filter(|(_, beyond)| *beyond != Score::ZERO);
        caps.fold(report, |report, (name, beyond)| {
            report.signal(name, beyond, None)
        })
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::{
        SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_RECORD_MAX_BYTES, SPAM_REFUSAL_THRESHOLD_DEFAULT,
        SPAM_SIGNAL_DETAIL_MAX_BYTES,
    };

    use super::*;
    use crate::authentication::SenderAuthentication;
    use crate::decision::{Decision, Thresholds};
    use crate::files::{FileClass, SCORED_INSTEAD};
    use crate::findings::{AccountFindings, ServerFindings};
    use crate::record::VerdictRecord;

    const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
    const REFUSAL: Score = Score::points(SPAM_REFUSAL_THRESHOLD_DEFAULT);

    fn score(found: Found) -> Score {
        ServerFindings::of_one_layer("content", found.report()).score()
    }

    /// The names of all there is take their place, and the texts are cut for them.
    #[test]
    fn a_record_has_room_for_every_sign_beside_every_class_of_file() {
        let detail = "d".repeat(SPAM_SIGNAL_DETAIL_MAX_BYTES);
        let mut findings = ServerFindings::default();
        let of_files = FileClass::ALL
            .iter()
            .fold(ServerReport::new(), |report, class| {
                report.signal(class.name(), SCORED_INSTEAD, Some(&detail))
            });
        let of_files = ["message-not-whole", "password-given", "listed-file"]
            .iter()
            .fold(of_files, |report, name| {
                report.signal(name, SCORED_INSTEAD, Some(&detail))
            });
        findings.add("files", Ok(of_files));
        let mut found = Found::new();
        for sign in ALL {
            found.add(sign, Some(detail.clone()));
        }
        findings.add("content", Ok(found.report()));
        let verdict = VerdictRecord::of(
            &findings,
            &AccountFindings::default(),
            Thresholds::default(),
            Decision::Junk,
            false,
        );
        let bytes = verdict.to_bytes().expect("encoded");
        assert!(bytes.len() <= SPAM_RECORD_MAX_BYTES);
        let read = VerdictRecord::from_bytes(&bytes).expect("read");
        assert_eq!(read.signals.len(), findings.signals().len());
        assert!(read.signals.len() > ALL.len());
    }

    #[test]
    fn no_sign_refuses_and_only_the_lists_decide_alone() {
        const { assert!(CAP.in_hundredths() < REFUSAL.in_hundredths()) };
        for group in Group::ALL {
            let (cap, _) = group.cap();
            assert_eq!(cap >= JUNK, group == Group::Listed, "{group:?}");
        }
        assert!(LISTED.points < JUNK && LISTED_BY_SEVERAL.points >= JUNK);
        for sign in ALL {
            assert!(sign.points <= sign.group.cap().0, "{}", sign.name);
            assert!(sign.points >= Score::ZERO, "{}", sign.name);
        }
        let names: std::collections::BTreeSet<_> = ALL.iter().map(|sign| sign.name).collect();
        assert_eq!(names.len(), ALL.len());
    }

    /// Some of the signs, others for each `at`, and whether a picture has a link.
    fn some(at: u64) -> (Vec<&'static Sign>, bool) {
        let state = (at + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let state = (state ^ state >> 31).wrapping_mul(0x5851_f42d_4c95_7f2d);
        // Few of them, or many.
        let state = if at.is_multiple_of(2) {
            state
        } else {
            state & state >> 23
        };
        let signs = ALL.iter().enumerate();
        let signs = signs.filter(|(at, _)| state >> at & 1 == 1);
        (signs.map(|(_, sign)| *sign).collect(), state >> 60 & 1 == 1)
    }

    fn of(signs: &[&'static Sign], is_linked: bool) -> Found {
        let mut found = Found::new();
        for sign in signs {
            found.add(sign, None);
            found.add(sign, None);
        }
        if !is_linked {
            found.has_no_linked_picture();
        }
        found
    }

    /// Whatever an honest message gathers, it is not in Junk by it: only a deceit or
    /// a list brings it there.
    #[test]
    fn nothing_but_a_deceit_or_a_list_reaches_junk() {
        let is_free = |sign: &&&Sign| !DECEITS.contains(*sign) && sign.group != Group::Listed;
        let all: Vec<_> = ALL.iter().filter(is_free).copied().collect();
        let most = score(of(&all, true));
        assert_eq!(most, CAP_WITHOUT_DECEIT);
        assert!(most + SenderAuthentication::IN_DOUBT < JUNK);
        for deceit in DECEITS {
            let all = [&all[..], &[*deceit]].concat();
            assert!(score(of(&all, true)) >= JUNK, "{}", deceit.name);
        }
    }

    /// The client and the files, the content and a missing proof together, whatever
    /// honest signs there are. More points of the first never make for fewer.
    #[test]
    fn the_first_round_and_the_content_share_what_honest_mail_may_have() {
        let is_free = |sign: &&&Sign| !DECEITS.contains(*sign) && sign.group != Group::Listed;
        let all: Vec<_> = ALL.iter().filter(is_free).copied().collect();
        let most = CAP_WITHOUT_DECEIT.in_hundredths();
        for count in 0..=all.len() {
            let mut before = Score::ZERO;
            for taken in (0..=most).step_by(50).map(Score::hundredths) {
                let mut found = of(&all[..count], true);
                found.shares_with(taken);
                let together = taken + score(found);
                assert!(together <= CAP_WITHOUT_DECEIT && together >= before);
                assert!(together + SenderAuthentication::IN_DOUBT < JUNK);
                before = together;
            }
        }
        // A deceit is no matter of how a client is set up.
        let mut found = of(&[TO_DATA], true);
        found.shares_with(CAP_WITHOUT_DECEIT);
        assert_eq!(score(found), TO_DATA.points);
    }

    /// What the content says of itself is what its signals are read as: all its points
    /// but those of the lists, unless it deceives.
    #[test]
    fn the_signs_of_honest_mail_are_told_from_the_others() {
        for at in 0..2_000 {
            let (signs, is_linked) = some(at);
            let findings = ServerFindings::of_one_layer("content", of(&signs, is_linked).report());
            let of_honest_mail = of_honest_mail(findings.signals().iter());
            let is_free = |sign: &&&Sign| sign.group != Group::Listed;
            let without_lists: Vec<_> = signs.iter().filter(is_free).copied().collect();
            let expected = match signs.iter().any(|sign| DECEITS.contains(sign)) {
                true => Score::ZERO,
                false => score(of(&without_lists, is_linked)),
            };
            // The bound of the whole content may take some more.
            let capped = findings.signals().iter().find(|it| it.name == CAPPED);
            let beyond = capped.map_or(Score::ZERO, |signal| signal.score);
            assert_eq!(
                of_honest_mail,
                (expected + beyond).max(Score::ZERO),
                "{signs:?}"
            );
        }
    }

    #[test]
    fn one_more_sign_never_takes_points_away() {
        for at in 0..2_000 {
            let (signs, is_linked) = some(at);
            let before = score(of(&signs, is_linked));
            for sign in ALL {
                let after = score(of(&[&signs[..], &[*sign]].concat(), is_linked));
                assert!(after >= before, "{} to {signs:?}", sign.name);
            }
        }
    }

    /// Whatever is found, each group and the whole stay below their caps, and the
    /// signals say how the score comes about.
    #[test]
    fn the_points_stay_below_the_caps_and_add_up() {
        for at in 0..2_000 {
            let (signs, is_linked) = some(at);
            let found = of(&signs, is_linked);
            let of = |group: Group| {
                let cap = match group {
                    Group::Shape => found.shape_cap,
                    group => group.cap().0,
                };
                found.points(group).min(cap).in_hundredths()
            };
            let all: i32 = Group::ALL.into_iter().map(of).sum();
            let advertising = of(Group::Shape) + of(Group::Bulk);
            let most = CAP_OF_ADVERTISING.in_hundredths();
            let listed = of(Group::Listed);
            let others = all - listed - (advertising - most).max(0);
            let others = if signs.iter().any(|sign| DECEITS.contains(sign)) {
                others
            } else {
                others.min(CAP_WITHOUT_DECEIT.in_hundredths())
            };
            let wanted = (listed + others).min(CAP.in_hundredths());
            assert_eq!(score(found).in_hundredths(), wanted, "{signs:?}");
        }
    }
}
