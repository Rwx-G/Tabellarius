//! Who sent a message, over real sockets and a real DNS: the layer that is in
//! service, on the messages it is there for.

use std::net::Ipv4Addr;

use tabellarius_mime::authentication_results;
use tabellarius_sandbox::{Program, Role, Sandbox};

use super::*;

#[path = "../../../../dns/tests/support/texts.rs"]
mod texts;

/// Signed by `example.net` with [`KEY`], with a forged header above.
const SIGNED: &str = include_str!("../../../../spam/tests/fixtures/signed.eml");
const KEY: &str = include_str!("../../../../spam/tests/fixtures/signed.key");

/// What the DNS says of the domains here, of which one refuses what it did not
/// send and one has it put aside.
fn published(name: &str) -> Option<String> {
    let text = match name {
        "example.net" => "v=spf1 ip4:127.0.0.1 -all",
        "s._domainkey.example.net" => KEY.trim_end(),
        "_dmarc.example.net" | "_dmarc.refuses.example" => "v=DMARC1; p=reject",
        "_dmarc.sets-aside.example" => "v=DMARC1; p=quarantine",
        _ => return None,
    };
    Some(text.to_owned())
}

impl Stage {
    /// A server that asks the nameserver of [`published`], at `address`, and
    /// what that one is asked.
    async fn that_asks(address: Ipv4Addr) -> (Self, Arc<Mutex<Vec<String>>>) {
        let directory = std::env::temp_dir().join(format!(
            "tabellarius-asks-{}-{}",
            std::process::id(),
            address.octets()[3]
        ));
        std::fs::create_dir_all(&directory).expect("created");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let names = Arc::clone(&asked);
        let text_of = move |name: &str| {
            names.lock().expect("no panic").push(name.to_owned());
            published(name)
        };
        let dns = texts::resolver_of(&directory, address, Duration::ZERO, text_of).await;
        std::fs::remove_dir_all(&directory).expect("removed");
        let senders = SenderChecks::new(Arc::new(dns), Arc::new(SystemClock));
        let spam = crate::settings::assemble().expect("settings").spam;
        // Its messages have no picture, so it starts no child.
        let stop = CancellationToken::new();
        let sandbox = Sandbox::new(Program::this_one(Role::Image), stop, |_| {});
        let layers = crate::spam::server_layers(senders.clone(), Arc::new(sandbox), &spam);
        let mut stage = Self::judged_by(layers).await;
        stage.senders = senders;
        (stage, asked)
    }
}

impl Peer {
    /// Says that `sender` has `text` for `recipients`, and gives the reply.
    async fn sends(&mut self, sender: &str, recipients: &[&str], text: &str) -> String {
        let mail = format!("MAIL FROM:<{sender}>\r\n");
        let to = recipients.iter().map(|to| format!("RCPT TO:<{to}>\r\n"));
        for command in [mail].into_iter().chain(to) {
            let reply = self.say(&command).await;
            assert!(reply.starts_with("250 "), "{command}: {reply}");
        }
        assert!(self.say("DATA\r\n").await.starts_with("354 "));
        self.say(&whole(text)).await
    }

    async fn greeted(at: SocketAddr) -> Self {
        let mut peer = Self::connect(at).await;
        assert!(peer.reply().await.starts_with("220 "));
        let reply = peer.say("EHLO mx.example.net\r\n").await;
        assert!(reply.starts_with("250 "), "{reply}");
        peer
    }
}

/// The results in the one `Authentication-Results` header of `text`, each
/// method with what it found.
fn found(text: &str) -> Vec<(String, String)> {
    let mut values = text.match_indices("Authentication-Results:");
    let (at, name) = values.next().expect("a header");
    assert_eq!(values.next(), None, "{text}");
    // Below the return path alone.
    assert_eq!(text[..at].lines().count(), 1, "{text}");
    let value = &text[at + name.len()..];
    let (value, _) = value.split_once("\r\nReceived:").expect("the trace");
    let read = authentication_results(value.as_bytes()).expect("it reads");
    assert_eq!(read.authserv_id, MAIL_HOST);
    let results = read.results.into_iter();
    results.map(|found| (found.method, found.result)).collect()
}

/// The signature leaves out the forged header that is removed, so whoever
/// verifies the stored message finds it whole.
#[tokio::test]
async fn the_results_are_stored_and_the_message_still_verifies() {
    let (stage, _) = Stage::that_asks(Ipv4Addr::new(127, 0, 53, 71)).await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    let expected = [
        ("x-tls", "none"),
        ("spf", "pass"),
        ("dmarc", "pass"),
        ("arc", "none"),
        ("dkim", "pass"),
    ];
    let expected = expected.map(|(method, result)| (method.to_owned(), result.to_owned()));
    let sent_on = |stored: &str| {
        // As a server that takes it from this one has it.
        stored.replacen("Authentication-Results: mail.example.com", "X-Before: a", 1)
    };
    let mut text = SIGNED.to_owned();
    for (index, way) in WAYS.into_iter().enumerate() {
        let reply = peer.sends("ann@example.net", way.recipients(), &text).await;
        assert!(reply.starts_with("250 "), "{reply}");
        stage.fan_out().await;
        for account in stage.accounts(way) {
            let messages = stage.messages(account).await;
            let (row, stored) = messages.last().expect("a message");
            assert_eq!(found(stored), expected, "{way:?}");
            assert_eq!(row.size, stored.len() as u64);
            text = sent_on(stored);
        }
        assert_eq!(stage.messages(stage.account).await.len(), index + 1);
    }
    drop(peer);
    listening.stop().await;
    stage.close().await;
}

#[tokio::test]
async fn the_policy_of_the_author_is_followed() {
    let (stage, asked) = Stage::that_asks(Ipv4Addr::new(127, 0, 53, 72)).await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    // Whoever has no recipient to name learns nothing of the DNS.
    peer.say("MAIL FROM:<ann@refuses.example>\r\n").await;
    peer.say("RCPT TO:<nobody@example.org>\r\n").await;
    peer.say("RSET\r\n").await;
    let asked_for = |name: &str| {
        let asked = asked.lock().expect("no panic");
        asked.iter().any(|asked| asked.ends_with(name))
    };
    assert!(!asked_for("refuses.example"));

    let forged = |domain: &str| format!("From: a@{domain}\r\nSubject: Hello\r\n\r\nPay.\r\n");
    let user = ["user01@example.org"];
    let refused = peer
        .sends("ann@refuses.example", &user, &forged("refuses.example"))
        .await;
    assert!(refused.starts_with("550 5.7.1 "), "{refused}");
    assert!(asked_for("refuses.example"));
    stage.assert_nothing_was_written().await;

    let taken = peer
        .sends("ann@refuses.example", &user, &forged("sets-aside.example"))
        .await;
    assert!(taken.starts_with("250 "), "{taken}");
    let mailboxes = stage
        .store
        .read(DatabaseName::Account(stage.account), |connection| {
            connection.query_row(
                "SELECT name FROM mailboxes JOIN memberships ON mailbox_id = mailboxes.id",
                [],
                |row| row.get::<_, String>(0),
            )
        });
    assert_eq!(mailboxes.await.expect("one"), "Junk");
    drop(peer);
    listening.stop().await;
    stage.close().await;
}
