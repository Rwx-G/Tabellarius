//! The signs of who writes, and the points of each.

use crate::facts::{Alike, Facts, Warning};
use crate::findings::{AccountReport, Signal};
use crate::ordinary;
use crate::score::Score;

/// How much a sign says of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Weight {
    /// Mail from anybody new has it.
    Hint,
    /// An honest message may have it: two people have one name, and somebody writes from
    /// another address than usual.
    Doubt,
    /// Nobody has it by chance: a deceit.
    Imitation,
}

/// Something the author of a message has.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Sign {
    name: &'static str,
    warning: Option<Warning>,
    weight: Weight,
    points: Score,
}

const fn told(warning: Warning, weight: Weight, hundredths: i32) -> Sign {
    Sign {
        name: warning.code(),
        warning: Some(warning),
        weight,
        points: Score::hundredths(hundredths),
    }
}

const fn untold(name: &'static str, weight: Weight, hundredths: i32) -> Sign {
    Sign {
        name,
        warning: None,
        weight,
        points: Score::hundredths(hundredths),
    }
}

/// What a doubt has, in hundredths. Hints and doubts are ordinary signs, and count within
/// the one bound of these ([`ordinary`](crate::ordinary)). What a reader makes of them is in
/// the warnings.
const IN_DOUBT: i32 = 90;

// First values: they are tuned on the corpora.
pub(super) const FIRST_FROM_THE_ADDRESS: &Sign =
    &told(Warning::FirstFromTheAddress, Weight::Hint, 20);
pub(super) const FIRST_FROM_THE_DOMAIN: &Sign =
    &told(Warning::FirstFromTheDomain, Weight::Hint, 20);
/// Whether somebody wrote before cannot be told of an author nothing proves.
pub(super) const AUTHOR_NOT_PROVED: &Sign = &untold("author-not-proved", Weight::Hint, 0);
/// Who wrote to the account is still being read.
pub(super) const AUTHORS_NOT_READ: &Sign = &untold("authors-not-read", Weight::Hint, 0);
pub(super) const NAME_OF_SOMEBODY_KNOWN: &Sign =
    &told(Warning::NameOfSomebodyKnown, Weight::Doubt, IN_DOUBT);
pub(super) const NAME_OF_THE_READER: &Sign =
    &told(Warning::NameOfTheReader, Weight::Doubt, IN_DOUBT);
pub(super) const ADDRESS_IN_THE_NAME: &Sign =
    &told(Warning::AddressInTheName, Weight::Doubt, IN_DOUBT);
pub(super) const DOMAIN_NEARLY_ANOTHER: &Sign =
    &told(Warning::DomainNearlyAnother, Weight::Doubt, 50);
pub(super) const LINK_LOOKS_LIKE_ANOTHER: &Sign =
    &told(Warning::LinkLooksLikeAnother, Weight::Doubt, IN_DOUBT);
pub(super) const MIXED_SCRIPTS: &Sign = &told(Warning::MixedScripts, Weight::Doubt, IN_DOUBT);
/// Honest domains have these two: the names of two houses look the same letter by letter,
/// and a provider puts the domain of its customer before its own.
pub(super) const DOMAIN_BEGINS_WITH_ANOTHER: &Sign =
    &told(Warning::DomainBeginsWithAnother, Weight::Doubt, 200);
pub(super) const DOMAIN_LOOKS_LIKE_ANOTHER: &Sign =
    &told(Warning::DomainLooksLikeAnother, Weight::Doubt, 200);
/// The same two of a domain that wrote before: somebody else of that house writes.
pub(super) const KNOWN_DOMAIN_BEGINS_WITH_ANOTHER: &Sign = &Sign {
    name: "domain-that-wrote-begins-with-another",
    ..told(Warning::DomainBeginsWithAnother, Weight::Doubt, IN_DOUBT)
};
pub(super) const KNOWN_DOMAIN_LOOKS_LIKE_ANOTHER: &Sign = &Sign {
    name: "domain-that-wrote-looks-like-another",
    ..told(Warning::DomainLooksLikeAnother, Weight::Doubt, IN_DOUBT)
};
/// The name of somebody, from a domain that looks like that of the same person, when that
/// one was known long before anything came from this domain and the User never said that it
/// is no spam. Without the last two, nobody can tell which of the two is the lookalike. It
/// alone is enough for Junk, and the one sign that is.
pub(super) const IMITATION: &Sign = &untold("somebody-known-imitated", Weight::Imitation, 650);

/// Every one of them.
#[cfg(test)]
const ALL: &[&Sign] = &[
    FIRST_FROM_THE_ADDRESS,
    FIRST_FROM_THE_DOMAIN,
    AUTHOR_NOT_PROVED,
    AUTHORS_NOT_READ,
    NAME_OF_SOMEBODY_KNOWN,
    NAME_OF_THE_READER,
    ADDRESS_IN_THE_NAME,
    DOMAIN_NEARLY_ANOTHER,
    LINK_LOOKS_LIKE_ANOTHER,
    MIXED_SCRIPTS,
    DOMAIN_BEGINS_WITH_ANOTHER,
    DOMAIN_LOOKS_LIKE_ANOTHER,
    KNOWN_DOMAIN_BEGINS_WITH_ANOTHER,
    KNOWN_DOMAIN_LOOKS_LIKE_ANOTHER,
    IMITATION,
];

/// The points of `signals`, all those of the layer, that count within the bound of the
/// ordinary signs.
pub(super) fn of_doubts<'s>(signals: impl Iterator<Item = &'s Signal>) -> Score {
    let is_counted = |signal: &&Signal| signal.name != IMITATION.name;
    signals.filter(is_counted).map(|signal| signal.score).sum()
}

/// The signal that takes away what is beyond the heaviest sign, for they all say that
/// somebody is not who a reader takes them for.
const CAPPED: &str = "relationship-capped";

/// The signs of one message.
#[derive(Default)]
pub(super) struct Found {
    signs: Vec<(&'static Sign, Option<String>)>,
    alike: Option<Alike>,
}

impl Found {
    /// Adds `sign`, which counts once: the first `detail` stays, which is of the message
    /// alone.
    pub(super) fn add(&mut self, sign: &'static Sign, detail: Option<&str>) {
        if !self.signs.iter().any(|(known, _)| *known == sign) {
            self.signs.push((sign, detail.map(str::to_owned)));
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.signs.is_empty()
    }

    /// Says that the reader may take `shown` for `known`. The first pair stays.
    pub(super) fn takes_for(&mut self, shown: &str, known: &str) {
        self.alike.get_or_insert_with(|| Alike {
            shown: shown.to_owned(),
            known: known.to_owned(),
        });
    }

    fn heaviest(&self, weight: Weight) -> Score {
        let signs = self.signs.iter().map(|(sign, _)| sign);
        let of_weight = signs.filter(|sign| sign.weight == weight);
        let points = of_weight.map(|sign| sign.points);
        points.max().unwrap_or(Score::ZERO)
    }

    fn sum(&self, is_counted: impl Fn(&Sign) -> bool) -> Score {
        let signs = self.signs.iter().map(|(sign, _)| sign);
        let counted = signs.filter(|sign| is_counted(sign));
        counted.map(|sign| sign.points).sum()
    }

    /// The points of an imitation, and those of honest mail: the hints, with the heaviest
    /// of the doubts unless there is an imitation.
    fn points(&self) -> (Score, Score) {
        let hints = self.sum(|sign| sign.weight == Weight::Hint);
        let deceit = self.heaviest(Weight::Imitation);
        if deceit > Score::ZERO {
            (deceit, hints)
        } else {
            (Score::ZERO, hints + self.heaviest(Weight::Doubt))
        }
    }

    /// What the layer finds, when the others left so many points to the ordinary signs.
    /// The points of the signals add up to the score.
    pub(super) fn report(self, left: Score) -> AccountReport {
        let all = self.sum(|_| true).in_hundredths();
        let (deceit, ordinary) = self.points();
        let beyond_the_heaviest = (deceit + ordinary).in_hundredths() - all;
        let beyond_the_bound = left.in_hundredths() - ordinary.in_hundredths();
        let facts = self.signs.iter().filter_map(|(sign, _)| sign.warning);
        let facts = facts.fold(Facts::new(), Facts::warning);
        let facts = self.alike.into_iter().fold(facts, Facts::alike);
        let signs = self.signs.iter();
        let report = signs.fold(AccountReport::new(), |report, (sign, detail)| {
            report.signal(sign.name, sign.points, detail.as_deref())
        });
        let caps = [
            (CAPPED, beyond_the_heaviest),
            (ordinary::CAPPED, beyond_the_bound),
        ];
        let caps = caps.into_iter().filter(|(_, beyond)| *beyond < 0);
        let report = caps.fold(report, |report, (name, beyond)| {
            report.signal(name, Score::hundredths(beyond), None)
        });
        report.tell(facts)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use tabellarius_types::limits::{SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_REFUSAL_THRESHOLD_DEFAULT};

    use super::*;
    use crate::SenderAuthentication;
    use crate::findings::AccountFindings;

    const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

    /// Every set of signs.
    fn sets() -> impl Iterator<Item = Vec<&'static Sign>> {
        let sets = 0..1_u32 << ALL.len();
        sets.map(|set| {
            let signs = ALL.iter().enumerate();
            let signs = signs.filter(|(at, _)| set >> at & 1 == 1);
            signs.map(|(_, &sign)| sign).collect()
        })
    }

    fn found(signs: &[&'static Sign], left: Score) -> AccountFindings {
        let mut found = Found::default();
        for sign in signs {
            found.add(sign, None);
            found.add(sign, None);
        }
        let mut findings = AccountFindings::default();
        findings.add("relationship", Ok(found.report(left)));
        findings
    }

    /// The rule that decides a doubt: with all the ordinary signs and learned words the
    /// others found and an author in doubt, nothing but an imitation puts a message in
    /// Junk, and that does alone.
    #[test]
    fn nothing_but_an_imitation_puts_a_message_in_junk() {
        const DOUBTED: Score = SenderAuthentication::IN_DOUBT;
        let most = ordinary::MOST_OF_ALL.in_hundredths();
        for signs in sets() {
            let is_imitation = signs.contains(&IMITATION);
            let mut before = Score::ZERO;
            for taken in (0..=most).step_by(50).chain([most]).map(Score::hundredths) {
                let left = Score::hundredths(most - taken.in_hundredths());
                let findings = found(&signs, left);
                let counted = of_doubts(findings.signals().iter());
                assert!(counted <= left, "{signs:?}: {counted}");
                let together = taken + findings.score();
                assert!(together >= before, "{signs:?}");
                before = together;
                if !is_imitation {
                    assert!(together <= ordinary::MOST_OF_ALL, "{signs:?}: {together}");
                    let score = together + DOUBTED;
                    assert!(score < JUNK, "{signs:?}: {score}");
                }
            }
            let alone = found(&signs, Score::ZERO).score();
            assert_eq!(alone >= JUNK, is_imitation, "{signs:?}");
        }
        const { assert!(IMITATION.points.in_hundredths() < 100 * SPAM_REFUSAL_THRESHOLD_DEFAULT) };
    }

    #[test]
    fn every_sign_is_told_and_the_heaviest_counts() {
        for (at, signs) in sets().enumerate().step_by(7) {
            let left = Score::hundredths(at as i32 % ordinary::MOST.in_hundredths());
            let findings = found(&signs, left);
            let warnings = signs.iter().filter_map(|sign| sign.warning);
            let warnings = warnings.fold(Facts::new(), Facts::warning);
            assert_eq!(findings.facts().warnings(), warnings.warnings());
            assert_eq!(findings.facts().looks_alike(), None);
            let shown = findings.signals().iter().map(|signal| signal.name.as_str());
            let shown: BTreeSet<_> = shown.collect();
            assert!(signs.iter().all(|sign| shown.contains(sign.name)));
            let points = findings.signals().iter().map(|signal| signal.score);
            assert_eq!(points.sum::<Score>(), findings.score());
        }
        let both = found(&[NAME_OF_SOMEBODY_KNOWN, MIXED_SCRIPTS], ordinary::MOST);
        assert_eq!(both.score(), Score::hundredths(IN_DOUBT));
        let first = found(
            &[FIRST_FROM_THE_ADDRESS, FIRST_FROM_THE_DOMAIN],
            ordinary::MOST,
        );
        assert_eq!(first.score(), Score::hundredths(40));
    }

    #[test]
    fn every_warning_has_a_sign() {
        let told = ALL.iter().filter_map(|sign| sign.warning);
        let told: BTreeSet<_> = told.map(Warning::code).collect();
        assert_eq!(told.len(), Warning::ALL.len());
        let names: BTreeSet<_> = ALL.iter().map(|sign| sign.name).collect();
        assert_eq!(names.len(), ALL.len());
    }
}
