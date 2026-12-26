//! What an account learned of its mail, over real sockets: from a message that
//! comes in to the verdict on the next one like it.

use tabellarius_spam::content::Content;
use tabellarius_spam::statistics::{
    AccountStatistics, Example, Label, Said, Source, Tokens, sign_with, train,
};
use tabellarius_spam::{AccountLayer, Decision, Score, Signal, VerdictRecord};
use tabellarius_types::actor::Origin;
use tabellarius_types::limits::{SPAM_EXAMPLES_PER_BATCH, SPAM_EXAMPLES_SURE};

use super::*;

const SPAM: &str = "From: Shop <offers@friend.example>\r\nSubject: Cheap watches\r\n\r\n\
    Buy the best cheap watches online today with a large discount at\r\n\
    https://offers.example/watches before the weekend is over\r\n\
    and this is what you have been to see for all of it\r\n";
const WANTED: &str = "From: Friend <a@friend.example>\r\nSubject: Lunch\r\n\r\n\
    Shall we have lunch near the station tomorrow at noon\r\n\
    and this is what you have been to see for all of it\r\n";

impl Stage {
    /// Has the account learn from the message `text`, of which its verdict kept what
    /// nobody could find out again, as often as makes it sure.
    pub(super) async fn learn(
        &self,
        text: &str,
        verdict: &VerdictRecord,
        label: Label,
        first: u64,
    ) {
        let message = tabellarius_mime::read(text.as_bytes());
        let said = Said {
            message: &message,
            bytes: text.as_bytes(),
            content: &Content::of(&message, text.as_bytes()),
            facts: &verdict.facts,
            proof: verdict.author_proof,
        };
        let tokens = Tokens::of(&said, &sign_with(&self.store), &mut || true);
        let tokens = tokens.expect("nothing stopped it");
        let ids: Vec<_> = (first..first + u64::from(SPAM_EXAMPLES_SURE)).collect();
        for ids in ids.chunks(SPAM_EXAMPLES_PER_BATCH) {
            let examples = ids.iter().map(|&id| {
                let id = MessageId::from_allocated(NonZeroU64::new(id).expect("not zero"));
                Example::new(id, label, Source::User, 0, &tokens)
            });
            let training = train(&self.store, self.account, examples.collect(), 0).await;
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::User, 0);
            training.expect("planned").add_to(&mut batch);
            let database = DatabaseName::Account(self.account);
            let committed = self.store.submit(database, batch).await;
            committed.expect("committed");
        }
    }
}

fn of_the_layer(verdict: &VerdictRecord) -> Option<&Signal> {
    let mut signals = verdict.signals.iter();
    signals.find(|signal| signal.layer == AccountStatistics::NAME)
}

/// The links are among what the verdict keeps: nobody asks for them again.
#[tokio::test]
async fn a_message_like_those_the_account_learned_from_has_points() {
    let (stage, _) = Stage::that_asks().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    let mut verdicts = Vec::new();
    for (uid, text) in [(1, SPAM), (2, WANTED)] {
        let to = ["user01@example.org"];
        let reply = peer.sends("offers@friend.example", &to, text).await;
        assert!(reply.starts_with("250 "), "{reply}");
        verdicts.push(stage.verdict_at("Inbox", uid).await);
    }
    for verdict in &verdicts {
        let is_there = verdict.layers.iter().find(|it| it.name == "statistics");
        assert_eq!(is_there.expect("in service").not_evaluated, None);
        assert_eq!(of_the_layer(verdict), None, "nobody trained anything");
    }
    let domains: Vec<_> = verdicts[0].facts.link_domains().iter().collect();
    assert_eq!(domains, ["offers.example"]);
    assert!(verdicts[0].author_proof.is_aligned());

    stage.learn(SPAM, &verdicts[0], Label::Spam, 1_000).await;
    stage
        .learn(WANTED, &verdicts[1], Label::Wanted, 5_000)
        .await;
    let to = ["user01@example.org"];
    for (uid, text) in [(3, SPAM), (4, WANTED)] {
        let reply = peer.sends("offers@friend.example", &to, text).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let verdict = stage.verdict_at("Inbox", uid).await;
        assert_eq!(verdict.decision, Decision::Inbox);
        let signal = of_the_layer(&verdict).expect("a signal");
        let detail = signal.detail.as_deref().expect("it says why");
        let start = if uid == 3 {
            // Not all the points: half of what the account has of its author is wanted.
            assert!(signal.score > Score::points(1), "{}", signal.score);
            "1.00 like spam; learned from 400 spam and 400 wanted; words: "
        } else {
            // Its author is the one of the spam as well.
            assert_eq!(signal.score, Score::ZERO);
            "0.00 like spam; learned from 400 spam and 400 wanted; words: "
        };
        assert!(detail.starts_with(start), "{detail}");
    }
    drop(peer);
    listening.stop().await;
    stage.close().await;
}
