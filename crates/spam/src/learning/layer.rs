//! The layer that judges a copy by what the accounts said of its sender and its text.

use std::sync::{Arc, Weak};

use tabellarius_pim::AddressKey;
use tabellarius_store::Store;

use crate::author::author;
use crate::compute::Compute;
use crate::findings::{AccountFindings, AccountReport, Cause, ServerFindings};
use crate::layer::{Account, AccountLayer};
use crate::mail::Mail;
use crate::ordinary;
use crate::score::Score;
use crate::statistics::{AccountStatistics, sign_with};
use crate::texts::{ListedBy, Texts, nearest};

use super::votes::{Others, Said, Sender, said};

/// Points for a copy whose sender the User had in Junk, or the other accounts did, or
/// whose text these have on the list of the server.
///
/// Only a sender whom authentication proves has any: a forged message says nothing of
/// the one it names. A text is known whoever sends it. What gives the most points
/// counts alone, and nothing takes points away. Being a layer of the account, it
/// refuses nothing.
///
/// Two moves of the User against an address have all their points, and also give back
/// those the words of the message took off: what they do about an author says more than
/// what they once kept says in favour of the next message. One may be a mistake, and so
/// may those against others of the domain. What the other accounts said is no better,
/// since people junk newsletters others read. All of these are as weak signs as those
/// honest mail has: together they are below Junk, by the one bound of `ordinary.rs`. They
/// have what the words the account learned and the doubts about the author left, so the
/// layer goes in a round after
/// [`AccountStatistics`](crate::statistics::AccountStatistics) and
/// [`Relationship`](crate::Relationship).
///
/// This does not keep the store open.
pub struct Votes {
    store: Weak<Store>,
    enough: Box<dyn Fn() -> usize + Send + Sync>,
}

impl Votes {
    /// The layer over the votes of `store`. `enough` says how many other accounts
    /// must agree, asked for each copy.
    pub fn new(store: &Arc<Store>, enough: impl Fn() -> usize + Send + Sync + 'static) -> Self {
        Self {
            store: Arc::downgrade(store),
            enough: Box::new(enough),
        }
    }
}

/// Whether `enough` of the others are against a sender, and more than twice as many
/// as are for it.
const fn agree(others: Others, enough: usize) -> bool {
    others.against >= enough && others.against > 2 * others.in_favor
}

/// The points of a text the Users have on the list: those of one of the Operator.
const KNOWN_TEXT: i32 = 3;

/// The messages of one address the User junks before the next ones go to Junk by that
/// alone.
const ENOUGH_MOVES: usize = 2;

/// The signal of what the account itself said, when it is one but not enough alone.
fn own_hint(said: Said) -> Option<(&'static str, i32)> {
    if said.own_of_the_address > 0 {
        return Some(("own-vote-on-address", 3));
    }
    if matches!(said.own_of_the_domain, (messages, addresses) if messages >= 3 && addresses >= 2) {
        return Some(("own-votes-on-domain", 3));
    }
    None
}

/// The signal of what the others said, when it is one.
fn of_others(said: Said, enough: usize, is_text_listed: bool) -> Option<(&'static str, i32)> {
    if is_text_listed {
        return Some(("votes-on-text", KNOWN_TEXT));
    }
    if agree(said.others_of_the_address, enough) {
        return Some(("votes-on-address", 2));
    }
    agree(said.others_of_the_domain, enough).then_some(("votes-on-domain", 1))
}

/// Gives back in `report` what the words took off, when the User junked
/// [`ENOUGH_MOVES`] messages of this address.
fn over_words(report: AccountReport, said: Said, taken_off: Score) -> AccountReport {
    match said.own_of_the_address >= ENOUGH_MOVES && taken_off > Score::ZERO {
        true => report.signal("own-votes-over-words", taken_off, None),
        false => report,
    }
}

/// The report of the signal that gives the most points: [`ENOUGH_MOVES`] of the User, or
/// a hint, which has what is `left` of the bound.
fn judge(said: Said, of_others: Option<(&str, i32)>, left: Score) -> AccountReport {
    let report = AccountReport::new();
    if said.own_of_the_address >= ENOUGH_MOVES {
        return report.signal("own-votes-on-address", Score::points(6), None);
    }
    // Of two with as many points the last one is taken.
    let hints = [of_others, own_hint(said)].into_iter().flatten();
    match hints.max_by_key(|(_, points)| *points) {
        Some((name, points)) => ordinary::within(report, left, (name, Score::points(points)), None),
        None => report,
    }
}

impl AccountLayer for Votes {
    const NAME: &'static str = "votes";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        account: &Account,
        of_the_server: &ServerFindings,
        earlier: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        let is_proved = of_the_server.author_proof().is_aligned();
        // One the Operator has too got its points for that.
        let text = of_the_server.facts().text_hash();
        let text = text.filter(|_| !Texts::has_known(of_the_server));
        if !is_proved && text.is_none() {
            return Ok(AccountReport::new());
        }
        let store = self.store.upgrade().ok_or(Cause::Unavailable)?;
        let author = author(mail.message()).filter(|_| is_proved);
        let sender = author.and_then(|author| {
            let address = AddressKey::of(author.address)?;
            let sign = sign_with(&store);
            Some(Sender::of(&address, author.domain.as_str(), &sign))
        });
        let said = match sender {
            Some(sender) => said(&store, account.id, sender).await,
            None => Ok(Said::default()),
        };
        let said = said.map_err(|_| Cause::Unavailable)?;
        let listed = match text {
            Some(text) => nearest(&store, text, ListedBy::Users).await,
            None => Ok(None),
        };
        let is_text_listed = listed.map_err(|_| Cause::Unavailable)?.is_some();
        let of_others = of_others(said, (self.enough)(), is_text_listed);
        let report = judge(said, of_others, ordinary::left(of_the_server, earlier));
        let taken_off = AccountStatistics::taken_off_for_words(earlier);
        Ok(over_words(report, said, taken_off))
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::{
        SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_VOTERS_MIN_ORGANIZATION, SPAM_VOTERS_MIN_PERSONAL,
    };

    use super::*;
    use crate::SenderAuthentication;

    fn others(against: usize, in_favor: usize) -> Others {
        Others { against, in_favor }
    }

    fn score(said: Said, enough: usize, is_text_listed: bool, left: Score) -> Score {
        let of_others = of_others(said, enough, is_text_listed);
        let report = judge(said, of_others, left);
        let mut findings = AccountFindings::default();
        findings.add(Votes::NAME, Ok(report));
        findings.score()
    }

    /// Each line of the table alone, and what is just below it.
    #[test]
    fn the_line_that_gives_the_most_counts_alone() {
        let given = |said| {
            score(
                said,
                SPAM_VOTERS_MIN_ORGANIZATION,
                false,
                ordinary::MOST_OF_ALL,
            )
        };
        let points = Score::points;
        let none = Said::default();
        assert_eq!(given(none), Score::ZERO);
        for (messages, expected) in [(1, 3), (2, 6), (20, 6)] {
            let own_of_the_address = messages;
            let said = Said {
                own_of_the_address,
                ..none
            };
            assert_eq!(given(said), points(expected));
        }
        for (own_of_the_domain, expected) in [((2, 2), 0), ((3, 1), 0), ((3, 2), 3)] {
            let said = Said {
                own_of_the_domain,
                ..none
            };
            assert_eq!(given(said), points(expected));
        }
        for ((against, in_favor), agree) in [
            ((1, 0), false),
            ((2, 0), true),
            ((2, 1), false),
            ((3, 1), true),
            // Five junk what three others keep.
            ((5, 3), false),
            ((7, 3), true),
        ] {
            let of_the_address = Said {
                others_of_the_address: others(against, in_favor),
                ..none
            };
            let of_the_domain = Said {
                others_of_the_domain: others(against, in_favor),
                ..none
            };
            assert_eq!(given(of_the_address), points(if agree { 2 } else { 0 }));
            assert_eq!(given(of_the_domain), points(i32::from(agree)));
        }
        let all = Said {
            own_of_the_address: 2,
            own_of_the_domain: (3, 2),
            others_of_the_address: others(9, 0),
            others_of_the_domain: others(9, 0),
        };
        assert_eq!(given(all), points(6));
        let listed = |said, left| score(said, 1, true, left);
        assert_eq!(listed(none, ordinary::MOST_OF_ALL), points(3));
        assert_eq!(listed(all, ordinary::MOST_OF_ALL), points(6));
    }

    /// Two moves of one User are enough for that User. One is not, nor is whatever the
    /// others do, and they have no more than what other signs left of their bound.
    #[test]
    fn a_hint_sends_nothing_to_junk_beside_ordinary_signs() {
        const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
        let most = ordinary::MOST_OF_ALL.in_hundredths();
        for enough in [SPAM_VOTERS_MIN_PERSONAL, SPAM_VOTERS_MIN_ORGANIZATION] {
            let of_others = Said {
                others_of_the_address: others(1_000, 0),
                others_of_the_domain: others(1_000, 0),
                ..Said::default()
            };
            let one_move = Said {
                own_of_the_address: 1,
                ..of_others
            };
            let on_the_domain = Said {
                own_of_the_domain: (1_000, 1_000),
                ..of_others
            };
            let said = [of_others, one_move, on_the_domain];
            for (said, is_text_listed) in said.map(|said| [(said, false), (said, true)]).concat() {
                for left in (0..=most).map(Score::hundredths) {
                    let points = score(said, enough, is_text_listed, left);
                    assert!(points <= left);
                    assert!(points > Score::ZERO || left == Score::ZERO);
                    let ordinary = Score::hundredths(most - left.in_hundredths());
                    assert!(points + ordinary + SenderAuthentication::IN_DOUBT < JUNK);
                }
            }
        }
        // Two of them are enough whatever the words say in favour, and nobody else's are.
        for (messages, expected) in [(0, 0), (1, 0), (2, 3)] {
            let said = Said {
                own_of_the_address: messages,
                others_of_the_address: others(9, 0),
                ..Said::default()
            };
            let report = over_words(AccountReport::new(), said, Score::points(3));
            let mut findings = AccountFindings::default();
            findings.add(Votes::NAME, Ok(report));
            assert_eq!(findings.score(), Score::points(expected));
        }
        // Two have all their points, whatever is left.
        let own = Said {
            own_of_the_address: 2,
            others_of_the_address: others(9, 0),
            ..Said::default()
        };
        assert_eq!(score(own, 1, true, Score::ZERO), JUNK);
    }
}
