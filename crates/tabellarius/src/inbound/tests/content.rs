//! What a message says and where it leads, over real sockets: from port 25 to the
//! record that explains where it was filed.

use std::net::Ipv4Addr;

use tabellarius_spam::{MessageContent, ServerRound, VerdictRecord};
use tabellarius_store::{MailboxName, WhichMessage};

use super::*;
use crate::test_nameserver::{Nameserver, Reply};

/// A page of advertising in one picture, with words for the filters below it.
pub(super) fn advertisement() -> String {
    let words = "Dear sir the weather of the river was calm and nine horses drank there ";
    let hidden: String = (0..8).map(|at| format!("{words}{at}part{at} ")).collect();
    format!(
        "From: Offers <offers@friend.example>\r\nSubject: Today\r\n\
         Content-Type: text/html; charset=utf-8\r\n\r\n\
         <a href=\"https://offers.example/a?b=c\">\r\n\
         <img src=\"https://cdn.example/a.jpg\" width=600 height=800></a>\r\n\
         <div style=\"font-size:0;color:#fff\">{hidden}</div>\r\n"
    )
}

impl Stage {
    /// The record of the one message in `mailbox` of the account.
    pub(super) async fn verdict_in(&self, mailbox: &str) -> VerdictRecord {
        self.verdict_at(mailbox, 1).await
    }

    /// The record of the message with this UID in `mailbox`.
    pub(super) async fn verdict_at(&self, mailbox: &str, uid: u32) -> VerdictRecord {
        let verdict = self.verdict_of(mailbox, uid).await;
        verdict.unwrap_or_else(|| panic!("it is not in {mailbox}"))
    }

    /// The record of the message with this UID in `mailbox`, if there is one.
    pub(super) async fn verdict_of(&self, mailbox: &str, uid: u32) -> Option<VerdictRecord> {
        self.verdict_for(self.account, mailbox, uid).await
    }

    /// The record of the message with this UID in `mailbox` of `account`, if there is
    /// one.
    pub(super) async fn verdict_for(
        &self,
        account: AccountId,
        mailbox: &str,
        uid: u32,
    ) -> Option<VerdictRecord> {
        let which = WhichMessage::Place {
            mailbox: MailboxName::parse(mailbox).expect("a name"),
            uid,
        };
        let found = self.store.judged_messages(account, which).await;
        let verdict = found.expect("read").pop()?.verdict;
        let verdict = verdict.expect("it was judged");
        Some(VerdictRecord::from_bytes(&verdict).expect("of this build"))
    }
}

fn names(verdict: &VerdictRecord) -> Vec<&str> {
    verdict.signals.iter().map(|signal| &*signal.name).collect()
}

#[tokio::test]
async fn an_advertisement_in_a_picture_is_in_junk_and_the_record_says_why() {
    let (stage, _) = Stage::that_asks().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    let to = ["user01@example.org"];
    let text = advertisement();
    let reply = peer.sends("offers@friend.example", &to, &text).await;
    assert!(reply.starts_with("250 "), "{reply}");
    let verdict = stage.verdict_in("Junk").await;
    let names = names(&verdict);
    for wanted in ["hidden-text-much", "picture-large"] {
        assert!(names.contains(&wanted), "{names:?}");
    }
    drop(peer);
    listening.stop().await;
    stage.close().await;
}

/// The honest mail of the corpus from servers nothing speaks for: what the layer
/// finds and a missing proof of the author together file none of it in Junk.
#[tokio::test]
async fn honest_mail_nothing_proves_stays_in_the_inbox() {
    let corpus = concat!(env!("CARGO_MANIFEST_DIR"), "/../spam/tests/corpus/ham");
    let files = std::fs::read_dir(corpus).expect("the corpus");
    let files = files.map(|file| std::fs::read_to_string(file.expect("read").path()));
    let mails: Vec<_> = files
        .map(|mail| mail.expect("a text").replace('\n', "\r\n"))
        // The DNS here speaks for the servers of these two.
        .map(|mail| mail.replace("friend.example", "friends.example"))
        .map(|mail| mail.replace("example.net", "other.example"))
        // This stage has no sandbox to look at a picture in.
        .filter(|mail| !mail.contains("Content-Type: image/"))
        .collect();
    assert!(mails.len() > 20);
    let (stage, _) = Stage::that_asks().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    for mail in &mails {
        let from = mail.lines().find(|line| line.starts_with("From: "));
        let author = from.and_then(|line| line.split(['<', '>']).nth(1));
        let mut peer = Peer::greeted(listening.at).await;
        let to = ["user01@example.org"];
        let reply = peer.sends(author.expect("an address"), &to, mail).await;
        assert!(reply.starts_with("250 "), "{author:?}: {reply}");
    }
    let place = |mailbox: &str, uid| WhichMessage::Place {
        mailbox: MailboxName::parse(mailbox).expect("a name"),
        uid,
    };
    let account = stage.account;
    let junk = stage.store.judged_messages(account, place("Junk", 1)).await;
    assert!(junk.expect("read").is_empty());
    for uid in 1..=mails.len() {
        let uid = u32::try_from(uid).expect("few");
        let found = stage.store.judged_messages(account, place("Inbox", uid));
        let found = found.await.expect("read");
        let verdict = found[0].verdict.as_ref().expect("it was judged");
        let verdict = VerdictRecord::from_bytes(verdict).expect("of this build");
        let names = names(&verdict);
        assert!(names.contains(&"unauthenticated"), "{names:?}");
    }
    listening.stop().await;
    stage.close().await;
}

/// The nameserver is asked for each name once, and learns nothing else of a
/// message. One that is dead costs no message its delivery.
#[tokio::test]
async fn the_domain_of_a_link_is_looked_up_and_nothing_more_is_told() {
    const ZONE: &str = ".dbl.spamhaus.org";
    let is_dead = Arc::new(AtomicBool::new(false));
    let dead = Arc::clone(&is_dead);
    let nameserver = Nameserver::on("127.0.53.9", move |name| {
        if dead.load(Ordering::Relaxed) {
            return Reply::Failure;
        }
        match name.strip_suffix(ZONE) {
            Some("dbltest.com" | "evil.example") => {
                Reply::Addresses(vec![Ipv4Addr::new(127, 0, 1, 2)])
            }
            _ => Reply::NoName,
        }
    });
    let directory = std::env::temp_dir();
    let resolv_conf = directory.join(format!("tabellarius-links-{}", std::process::id()));
    nameserver.name_in(&resolv_conf);
    let dns = listed::resolver_of(&resolv_conf).await;
    let changes = watch::Sender::new(0);
    let services = Arc::new(services(dns, changes.subscribe()));
    let running = tokio::spawn(Arc::clone(&services).run());
    services.test(Some("spamhaus-dbl")).await.expect("known");

    for (host, wanted) in [
        ("evil.example", "link-listed"),
        ("late.example", "link-lists-silent"),
    ] {
        let round = ServerRound::new().with(MessageContent::new(Arc::clone(&services)));
        let stage = Stage::judged_by(Layers::none().then_server(round)).await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, Way::OneAccount).await;
        let text = format!(
            "From: a@example.net\r\nSubject: b\r\n\r\n\
             https://{host}/secretpath?u=secretparameter https://{host}/other\r\n"
        );
        let reply = peer.say(&whole(&text)).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let verdict = stage.verdict_in("Inbox").await;
        assert!(names(&verdict).contains(&wanted), "{:?}", names(&verdict));
        let asked = nameserver.asked();
        assert!(
            !asked.iter().any(|name| name.contains("secret")),
            "{asked:?}"
        );
        if host == "evil.example" {
            let name = format!("{host}{ZONE}");
            assert_eq!(asked.iter().filter(|asked| **asked == name).count(), 1);
        }
        drop(peer);
        listening.stop().await;
        stage.close().await;
        is_dead.store(true, Ordering::Relaxed);
    }
    running.abort();
    let _ = std::fs::remove_file(resolv_conf);
}
