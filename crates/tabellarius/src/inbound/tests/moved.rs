//! What a User says by moving mail with their client, over real sockets: from the
//! commands of each kind of client to the verdict on the next message of the sender.

use std::collections::BTreeMap;

use tabellarius_delivery::Delivery;
use tabellarius_spam::learning::{Learner, Votes};
use tabellarius_spam::{AccountLayer, Decision, Score, VerdictRecord};
use tabellarius_types::limits::SPAM_VOTERS_MIN_PERSONAL;

use super::*;
use crate::imap::tests::Stage as Client;

/// Whom the server at the address of the tests may write for.
const SENDER: &str = "offers@friend.example";

fn offer(number: usize) -> String {
    offer_of(SENDER, number)
}

fn offer_of(sender: &str, number: usize) -> String {
    format!("From: <{sender}>\r\nSubject: Offer {number}\r\n\r\nOffer number{number}\r\n")
}

impl Stage {
    pub(super) fn learner(&self) -> Learner<Arc<Delivery>> {
        let reading = Arc::new(Delivery::new(Arc::new(SystemClock)));
        Learner::new(
            Arc::clone(&self.store),
            reading,
            || SPAM_VOTERS_MIN_PERSONAL,
            self.metrics.spam_learning(),
        )
    }

    pub(super) async fn learn_what_was_moved(&self) {
        let learner = self.learner();
        while learner.step(self.account, false).await.expect("learned") {}
        learner.list_voted_texts().await.expect("listed");
    }

    /// Has the learner go through all the mail there is, as it does once a day, and then
    /// through what it wrote itself.
    pub(super) async fn learn_as_each_day(&self) {
        let learner = self.learner();
        for account in [self.account, self.other, self.account, self.other] {
            while learner.step(account, true).await.expect("learned") {}
        }
        learner.list_voted_texts().await.expect("listed");
    }

    /// The label the account learned for each message, by its subject in lower case.
    async fn labels(&self) -> BTreeMap<String, String> {
        let labels = self.store.read(DatabaseName::Account(self.account), |of| {
            let mut rows = of.prepare(
                "SELECT base_subject, label FROM spam_examples
                 JOIN messages ON messages.id = message_id",
            )?;
            let rows = rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        });
        labels.await.expect("read")
    }
}

pub(super) fn of_the_votes(verdict: &VerdictRecord) -> Option<(&str, Score)> {
    let mut signals = verdict.signals.iter();
    let signal = signals.find(|signal| signal.layer == <Votes as AccountLayer>::NAME)?;
    Some((&signal.name, signal.score))
}

/// The table of the words, by the commands clients were seen to send, or may.
#[tokio::test]
async fn each_client_says_the_same_with_its_own_commands() {
    // Each after `SELECT` of the Mailbox it names, about the only message there. The
    // first is the Inbox, where the message came.
    type Commands = &'static [(&'static str, &'static [&'static str])];
    const MARK: &str = "UID STORE 1:* +FLAGS.SILENT (\\Deleted)";
    const UNMARK: &str = "UID STORE 1:* -FLAGS.SILENT (\\Deleted)";
    let cases: [(Commands, Option<&str>); 10] = [
        (&[("INBOX", &["UID MOVE 1:* Junk"])], Some("spam")),
        (
            &[("INBOX", &["UID COPY 1:* Junk", MARK, "EXPUNGE"])],
            Some("spam"),
        ),
        // Marked, and never expunged.
        (&[("INBOX", &["UID COPY 1:* Junk", MARK])], Some("spam")),
        // And back again.
        (
            &[
                ("INBOX", &["UID MOVE 1:* Junk"]),
                ("Junk", &["UID MOVE 1:* INBOX"]),
            ],
            Some("wanted"),
        ),
        (
            &[
                ("INBOX", &["UID COPY 1:* Junk", MARK, "EXPUNGE"]),
                ("Junk", &["UID COPY 1:* INBOX", MARK, "EXPUNGE"]),
            ],
            Some("wanted"),
        ),
        // The mark is taken off the original and put on the copy.
        (
            &[
                ("INBOX", &["UID COPY 1:* Junk", MARK]),
                ("INBOX", &[UNMARK]),
                ("Junk", &[MARK, "EXPUNGE"]),
            ],
            None,
        ),
        // Junk emptied, through the Trash or not.
        (
            &[
                ("INBOX", &["UID MOVE 1:* Junk"]),
                ("Junk", &["UID MOVE 1:* Trash"]),
            ],
            Some("spam"),
        ),
        // Deleted, archived, read: nothing about spam.
        (&[("INBOX", &["UID MOVE 1:* Trash"])], None),
        (&[("INBOX", &["UID MOVE 1:* Archive"])], None),
        (&[("INBOX", &["UID STORE 1:* +FLAGS (\\Seen $Junk)"])], None),
    ];
    let (stage, _) = Stage::that_asks().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    let mail = (Arc::clone(&stage.store), Arc::clone(&stage.directory));
    let server = Client::of(mail, stage.account).await;
    let mut client = server.client().await;
    client.done("LOGIN user01 right").await;
    let mut expected = BTreeMap::new();
    for is_split in [false, true] {
        for (number, (commands, word)) in cases.iter().enumerate() {
            let number = number + if is_split { cases.len() } else { 0 };
            // Another each time, or the filter files them after a while.
            let sender = format!("offers{number}@friend.example");
            let text = offer_of(&sender, number);
            let reply = peer.sends(&sender, &["user01@example.org"], &text).await;
            assert!(reply.starts_with("250 "), "{reply}");
            for (mailbox, commands) in *commands {
                client.done(&format!("SELECT {mailbox}")).await;
                for command in *commands {
                    client.done(command).await;
                    if is_split {
                        stage.learn_what_was_moved().await;
                    }
                }
            }
            if let Some(word) = word {
                expected.insert(format!("offer {number}"), (*word).to_owned());
            }
            stage.learn_what_was_moved().await;
            assert_eq!(stage.labels().await, expected, "{commands:?}");
            // The next one is alone in both. This says nothing.
            for mailbox in ["INBOX", "Junk"] {
                client.done(&format!("SELECT {mailbox}")).await;
                client.done("UID MOVE 1:* Trash").await;
            }
        }
    }

    // A client that has the message puts another copy there.
    client.append("Junk", &offer(99)).await;
    stage.learn_what_was_moved().await;
    let labels = stage.labels().await;
    assert_eq!(labels.get("offer 99").map(String::as_str), Some("spam"));

    drop((peer, client));
    server.stop().await;
    listening.stop().await;
    stage.close().await;
}

/// UJ-3: a sender whose messages the User moved to Junk twice is there at once from
/// then on, and in no other account.
#[tokio::test]
async fn the_next_message_of_a_sender_goes_where_the_user_put_the_last_ones() {
    let (stage, _) = Stage::that_asks().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    let mail = (Arc::clone(&stage.store), Arc::clone(&stage.directory));
    let server = Client::of(mail, stage.account).await;
    let mut client = server.client().await;
    client.done("LOGIN user01 right").await;
    for (number, before) in [None, Some(("own-vote-on-address", Score::points(3)))]
        .into_iter()
        .enumerate()
    {
        let to = ["user01@example.org"];
        let reply = peer.sends(SENDER, &to, &offer(number)).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let uid = u32::try_from(number).expect("small") + 1;
        let verdict = stage.verdict_at("Inbox", uid).await;
        assert_eq!(of_the_votes(&verdict), before);
        client.done("SELECT INBOX").await;
        client.done("UID MOVE 1:* Junk").await;
        stage.learn_what_was_moved().await;
    }
    stage.assert_shown("tabellarius_spam_learned_total{label=\"spam\",source=\"user\"} 2");

    let reply = peer.sends(SENDER, &["user01@example.org"], &offer(2)).await;
    assert!(reply.starts_with("250 "), "{reply}");
    let verdict = stage.verdict_at("Junk", 3).await;
    assert_eq!(verdict.decision, Decision::Junk);
    let votes = ("own-votes-on-address", Score::points(6));
    assert_eq!(of_the_votes(&verdict), Some(votes));

    // To the others it is a hint.
    let reply = peer.sends(SENDER, &["user02@example.org"], &offer(3)).await;
    assert!(reply.starts_with("250 "), "{reply}");
    let verdict = stage.verdict_for(stage.other, "Inbox", 1).await;
    let verdict = verdict.expect("it is there");
    assert_eq!(
        of_the_votes(&verdict),
        Some(("votes-on-address", Score::points(2)))
    );

    // One message taken out of Junk ends it.
    client.done("SELECT Junk").await;
    client.done("UID MOVE 1:* INBOX").await;
    stage.learn_what_was_moved().await;
    let reply = peer.sends(SENDER, &["user01@example.org"], &offer(4)).await;
    assert!(reply.starts_with("250 "), "{reply}");
    let verdict = stage.verdict_at("Inbox", 6).await;
    assert_eq!(of_the_votes(&verdict), None);

    drop((peer, client));
    server.stop().await;
    listening.stop().await;
    stage.close().await;
}

/// A long text that `sender` sends to whoever has this `name`.
pub(super) fn market(sender: &str, name: &str) -> String {
    let lines = [
        "The winter market opens its doors with lamps, tables and wooden toys.",
        "Every order of this week travels to your garden without any cost at all.",
        "Our kitchen makes bread, soup and small cakes for whoever comes by early.",
        "Bring a friend and choose a bright colour for the windows of your house.",
        "Music plays on Saturday, when the prices of all the letters are halved.",
        "Whoever answers before the summer has a second season for the first one.",
        "The doctor says that coffee in the morning keeps the family in motion.",
        "Discover what the project of the quiet green valley means for your health.",
    ];
    // A short text escapes more often once its name is another.
    let days = ["today", "tomorrow", "on Sunday", "before Easter"];
    let lines = days.map(|day| lines.map(|line| format!("{line} Think of it {day}.")));
    let lines = lines.concat().join("\r\n");
    format!("From: <{sender}>\r\nSubject: Offer\r\n\r\nDear {name},\r\n{lines}\r\n")
}

/// What one User junked from two domains is known again for the others, whoever sends it
/// and with whatever name in it, and stays in their Inbox. One message moved back ends it.
#[tokio::test]
async fn a_text_that_was_junked_is_a_hint_to_the_others() {
    let (stage, _) = Stage::that_asks().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    let mail = (Arc::clone(&stage.store), Arc::clone(&stage.directory));
    let server = Client::of(mail, stage.account).await;
    let mut client = server.client().await;
    client.done("LOGIN user01 right").await;
    let text = market;
    let first = ["a@friend.example", "b@other.example"];
    for (sender, name) in first.into_iter().zip(["Alice", "Bob"]) {
        let to = ["user01@example.org"];
        let reply = peer.sends(sender, &to, &text(sender, name)).await;
        assert!(reply.starts_with("250 "), "{reply}");
    }
    client.done("SELECT INBOX").await;
    client.done("UID MOVE 1:* Junk").await;
    stage.learn_what_was_moved().await;

    let third = "c@third.example";
    let to_the_other = ["user02@example.org"];
    for (uid, expected) in [(1, Some("votes-on-text")), (2, None)] {
        let reply = peer
            .sends(third, &to_the_other, &text(third, "Charlotte"))
            .await;
        assert!(reply.starts_with("250 "), "{reply}");
        let verdict = stage.verdict_for(stage.other, "Inbox", uid).await;
        let verdict = verdict.expect("it is in the Inbox");
        assert_eq!(of_the_votes(&verdict).map(|(name, _)| name), expected);
        client.done("SELECT Junk").await;
        client.done("UID MOVE 1 INBOX").await;
        stage.learn_what_was_moved().await;
    }

    drop((peer, client));
    server.stop().await;
    listening.stop().await;
    stage.close().await;
}
