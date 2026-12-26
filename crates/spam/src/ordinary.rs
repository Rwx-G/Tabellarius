//! What honest mail has as well, whichever layers find it, and the one bound of its
//! points.
//!
//! A small server without a name, a locked file and a newsletter that hides a line are
//! each a doubt, and each layer bounds its own. Honest mail has several at once, and
//! nobody can list which: so all of them together have [`MOST`], and reach Junk in no
//! number.
//!
//! Nor do they with a proof of the author that is missing or failed. Mail that somebody
//! forwards fails SPF, and DMARC too when it was changed on the way: where the policy of
//! the domain asks for nothing, those points are as weak a sign. So they come first, and
//! where they are many the others have what they leave below Junk ([`most`],
//! [`most_of_all`]).
//!
//! The layers of the first round do not see each other. [`OrdinarySigns`] takes away
//! what they have together beyond the bound. In the same round
//! [`MessageContent`](crate::MessageContent) takes what they left of it, and does not
//! count in it what honest mail does not do by accident.
//!
//! What an account learned, how an author looks, what other accounts said and one move of
//! the User tell as little of a message alone: honest mail has words of ordinary business,
//! two people have one name, people junk newsletters that others read, and one move may be
//! a mistake. So the account layers share [`MOST_OF_ALL`] with those signs, one round
//! after the other: [`left`] says what the layers before left. First come the words of
//! [`AccountStatistics`], unless enough pairs of them are known from spam, then the doubts
//! of [`Relationship`], then [`Votes`](crate::learning::Votes), until the User moved two
//! messages of the author. Each says what was taken off.
//!
//! **A layer that comes later** and gives points for what honest mail does as well counts
//! in the same bound: one of the server in [`OrdinarySigns::points`], one of the accounts
//! in [`left`].

use std::sync::Arc;

use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

use crate::authentication::SenderAuthentication;
use crate::compute::Compute;
use crate::connection::Connection;
use crate::content::MessageContent;
use crate::files::Files;
use crate::findings::{AccountFindings, AccountReport, Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;
use crate::relationship::Relationship;
use crate::score::Score;
use crate::statistics::AccountStatistics;

/// The most points of all the signs honest mail has as well that the server layers find.
pub(crate) const MOST: Score = Score::points(4);

/// The most points of those signs, of learned words that may not decide, of doubts about
/// the author, of what other accounts said and of one move of the User, together. The next
/// hundredth would reach Junk with a proof of the author that is in doubt.
pub(crate) const MOST_OF_ALL: Score = Score::hundredths(449);

/// The most points below Junk.
const BELOW_JUNK: i32 = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths() - 1;

/// What is left of `most` with so many points for a missing or failed proof.
const fn with_proof(most: Score, of_the_proof: Score) -> Score {
    let below_junk = BELOW_JUNK - of_the_proof.in_hundredths();
    match most.in_hundredths() {
        most if most <= below_junk => Score::hundredths(most),
        _ if below_junk < 0 => Score::ZERO,
        _ => Score::hundredths(below_junk),
    }
}

/// [`MOST`] beside so many points for a missing or failed proof of the author.
pub(crate) const fn most(of_the_proof: Score) -> Score {
    with_proof(MOST, of_the_proof)
}

/// [`MOST_OF_ALL`] beside them.
pub(crate) const fn most_of_all(of_the_proof: Score) -> Score {
    with_proof(MOST_OF_ALL, of_the_proof)
}

const _: () = assert!(MOST.in_hundredths() <= MOST_OF_ALL.in_hundredths());

const _: () = assert!(
    most_of_all(SenderAuthentication::IN_DOUBT).in_hundredths() == MOST_OF_ALL.in_hundredths(),
    "a proof that is only in doubt takes from the bound"
);

const _: () = assert!(
    Connection::MOST_OF_HONEST_CLIENTS.in_hundredths() <= MOST.in_hundredths(),
    "the client of an honest message passes the bound alone"
);

const _: () = assert!(
    Files::MOST_OF_ONE_HONEST_FILE.in_hundredths() <= MOST.in_hundredths(),
    "a file of an honest message passes the bound alone"
);

/// The signal that takes away what is beyond the bound.
pub(crate) const CAPPED: &str = "ordinary-capped";

/// The points `findings` of the first round have for what honest mail has as well,
/// before the bound.
fn of_first_round(findings: &ServerFindings) -> Score {
    Connection::of_honest_clients(findings) + Files::of_honest_files(findings)
}

/// [`most`] of a message with these `findings`.
fn most_for(findings: &ServerFindings) -> Score {
    most(SenderAuthentication::points(findings))
}

/// What the first round left of [`most`].
pub(crate) fn left_by_the_first_round(findings: &ServerFindings) -> Score {
    let left = most_for(findings).in_hundredths() - of_first_round(findings).in_hundredths();
    Score::hundredths(left.max(0))
}

/// What the layers of the server, and those of the account in the rounds before, left of
/// [`most_of_all`]: nothing when not all of what they found is known.
pub(crate) fn left(of_the_server: &ServerFindings, of_the_account: &AccountFindings) -> Score {
    if of_the_server.found.left_out > 0 || of_the_account.found.left_out > 0 {
        return Score::ZERO;
    }
    let taken = OrdinarySigns::points(of_the_server)
        + AccountStatistics::of_words_that_do_not_decide(of_the_account)
        + Relationship::of_doubts(of_the_account);
    beside(taken, SenderAuthentication::points(of_the_server))
}

/// What signs of `taken` points leave of [`most_of_all`].
pub(crate) fn beside(taken: Score, of_the_proof: Score) -> Score {
    let most = most_of_all(of_the_proof);
    Score::hundredths((most.in_hundredths() - taken.in_hundredths()).max(0))
}

/// `report` with the signal `name`, which has its `points`, and with another that takes
/// off those beyond what is `left`.
pub(crate) fn within(
    report: AccountReport,
    left: Score,
    (name, points): (&str, Score),
    detail: Option<&str>,
) -> AccountReport {
    let report = report.signal(name, points, detail);
    let beyond = left.in_hundredths() - points.in_hundredths();
    match beyond {
        ..0 => report.signal(CAPPED, Score::hundredths(beyond), None),
        _ => report,
    }
}

/// The layer that bounds what the client and the files of a message have together for
/// signs of honest mail. It goes in the round after theirs.
pub struct OrdinarySigns;

impl OrdinarySigns {
    /// The most points of them all in the server layers.
    pub const MOST: Score = MOST;

    /// The most of a message that has so many points for a missing or failed proof of its
    /// author.
    pub const fn most(of_the_proof: Score) -> Score {
        most(of_the_proof)
    }

    /// The points they have in the `findings` of all the server layers. Beside a deceit
    /// what the content has is no matter of honest mail.
    pub fn points(findings: &ServerFindings) -> Score {
        let all = of_first_round(findings) + MessageContent::of_honest_mail(findings);
        all.min(most_for(findings))
    }
}

impl ServerLayer for OrdinarySigns {
    const NAME: &'static str = "ordinary";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        earlier: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let beyond = most_for(earlier).in_hundredths() - of_first_round(earlier).in_hundredths();
        let report = ServerReport::new();
        Ok(match beyond {
            ..0 => report.signal(CAPPED, Score::hundredths(beyond), None),
            _ => report,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::AccountLayer;
    use crate::learning::Votes;
    use crate::statistics::Judgement;

    /// The files and the client share the bound, and what is no doubt is left as it is.
    #[test]
    fn only_what_honest_mail_has_is_bounded() {
        let of = |layer: &'static str, signals: &[(&'static str, i32)]| {
            let report = signals.iter().fold(ServerReport::new(), |report, signal| {
                report.signal(signal.0, Score::points(signal.1), None)
            });
            ServerFindings::of_one_layer(layer, report)
        };
        for (layer, signals, points) in [
            ("files", &[("active-page", 4)][..], 4),
            ("files", &[("message-not-whole", 4), ("locked-file", 4)], 8),
            ("files", &[("locked-file", 4), ("password-given", 2)], 4),
            ("files", &[("script", 6), ("active-page", 0)], 0),
            ("files", &[("macros", 6)], 0),
            ("files", &[("program", 8), ("listed-file", 5)], 0),
            (
                "connection",
                &[("no-reverse-name", 2), ("address-listed", 3)],
                2,
            ),
            ("content", &[("active-page", 4)], 0),
        ] {
            let findings = of(layer, signals);
            assert_eq!(
                of_first_round(&findings),
                Score::points(points),
                "{signals:?}"
            );
            let left = Score::points(4 - points.min(4));
            assert_eq!(left_by_the_first_round(&findings), left, "{signals:?}");
        }
    }

    /// The server layers, the learned words, the doubts about the author and the votes of
    /// others are added one after the other: whatever each has, all are below Junk with
    /// whatever proof is missing or failed, and each says what it was cut by. Words that
    /// may decide take nothing from the doubts and the votes.
    #[test]
    fn the_account_layers_share_one_bound_with_the_server_layers() {
        let junk = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
        let mut were_cut = [false; 3];
        let proofs = [0, 50, 100, 150, 151, 200, 250, 300, 599, 700];
        let proofs = proofs.map(Score::hundredths);
        let of_the_server = (0..=8).map(|half| Score::hundredths(50 * half));
        for (proof, of_the_server) in
            of_the_server.flat_map(|files| proofs.map(|proof| (proof, files)))
        {
            let report = ServerReport::new().signal("dmarc-fail", proof, None);
            let mut server = ServerFindings::of_one_layer(SenderAuthentication::NAME, report);
            let files = ServerReport::new().signal("locked-file", of_the_server, None);
            server.add(Files::NAME, Ok(files));
            let beyond = most(proof).in_hundredths() - of_the_server.in_hundredths();
            if beyond < 0 {
                let capped = ServerReport::new();
                let capped = capped.signal(CAPPED, Score::hundredths(beyond), None);
                server.add(OrdinarySigns::NAME, Ok(capped));
            }
            let of_the_server = server.score().in_hundredths() - proof.in_hundredths();
            let of_the_server = Score::hundredths(of_the_server);
            for words in (-300..=490).step_by(10).map(Score::hundredths) {
                for may_decide in [false, true] {
                    let judgement = Judgement {
                        points: words,
                        may_decide,
                        ..Judgement::default()
                    };
                    let mut account = AccountFindings::default();
                    let place = left(&server, &account);
                    let report = AccountStatistics::report_of(&judgement, place);
                    account.add(AccountStatistics::NAME, Ok(report));
                    let learned = account.score();
                    // Those of few examples decide nothing.
                    let decides = may_decide && words > Score::hundredths(49);
                    if decides {
                        assert_eq!(learned, words);
                    }
                    let place = left(&server, &account);
                    let report = Relationship::doubts(place);
                    account.add(Relationship::NAME, Ok(report));
                    let of_doubts = account.score().in_hundredths() - learned.in_hundredths();
                    let place = left(&server, &account);
                    let votes = ("votes-on-text", Score::points(3));
                    let report = within(AccountReport::new(), place, votes, None);
                    account.add(Votes::NAME, Ok(report));
                    let together = account.score().in_hundredths() - learned.in_hundredths();
                    let of_others = together - of_doubts;
                    let counted = if decides {
                        Score::ZERO
                    } else {
                        learned.max(Score::ZERO)
                    };
                    let ordinary = of_the_server + counted + Score::hundredths(together);
                    assert!(ordinary <= MOST_OF_ALL);
                    assert!(ordinary == Score::ZERO || ordinary + proof < junk);
                    let is_cut = |layer: &str| {
                        let mut signals = account.found.signals.iter();
                        signals.any(|signal| signal.layer == layer && signal.name == CAPPED)
                    };
                    let layers = [AccountStatistics::NAME, Relationship::NAME, Votes::NAME];
                    let cut = layers.map(is_cut);
                    let all_doubts = Relationship::MOST_DOUBTS.in_hundredths();
                    let expected = [learned < words, of_doubts < all_doubts, of_others < 300];
                    assert_eq!(cut, expected);
                    for (were, is) in were_cut.iter_mut().zip(cut) {
                        *were |= is;
                    }
                }
            }
        }
        assert_eq!(were_cut, [true; 3]);
    }

    /// Of signals that were left out nobody knows what they were.
    #[test]
    fn nothing_is_left_when_signals_were_left_out() {
        let (mut server, mut account) = (ServerFindings::default(), AccountFindings::default());
        assert_eq!(left(&server, &account), MOST_OF_ALL);
        account.found.left_out = 1;
        assert_eq!(left(&server, &account), Score::ZERO);
        account.found.left_out = 0;
        server.found.left_out = 1;
        assert_eq!(left(&server, &account), Score::ZERO);
    }
}
