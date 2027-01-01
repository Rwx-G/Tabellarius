//! The DKIM signatures of the mail that leaves, through the queue and the
//! delivery: with which keys each attempt signs, what leaves unsigned, what
//! waits, and what the Administrator is told of it. That others take these
//! signatures for good is for the tests of `fuzz/`, which have a verifier.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
mod hosted;
mod logs;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::sync::Arc;
use std::time::Duration;

use hosted::{Hosted, families, intents};
use peers::{END, Peer, Say, Stage};
use tabellarius_queue::{Answer, DeliveryStatus, OwnCause, QueueFamily, attempts};
use tabellarius_smtp::outbound::{Signer, signatures_of};
use tabellarius_store::DatabaseName;
use tabellarius_types::Clock;
use tabellarius_types::alert::{Alert, AlertKey, UnsignedEffect};
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{OUTBOUND_PIECE_BYTES, outbound_retry_pause};

const DOMAIN: &str = "example.org";
const TO: &str = "user02@example.net";
const TEXT: &str = "From: User <user01@example.org>\r\nSubject: hello\r\n\r\nhello\r\n";

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

struct Site {
    stage: Stage,
    hosted: Hosted,
}

impl Site {
    /// A server whose mail goes to one that answers as `peer`.
    async fn start_with(test: &str, peer: Peer) -> Self {
        let registry = families().family::<QueueFamily>().build();
        let mut stage = Stage::open_with(test, registry.expect("a registry"), intents()).await;
        let hosted = Hosted::load(&stage.scratch.store).await;
        stage.signer = Arc::new(Signer::new(
            Arc::clone(&hosted.keys),
            Arc::clone(&hosted.alerts) as _,
        ));
        stage.net.domain("example.net", 1, peer);
        stage.deliver(Duration::from_secs(60));
        Self { stage, hosted }
    }

    async fn start(test: &str) -> Self {
        Self::start_with(test, Peer::new(&["8BITMIME", "SMTPUTF8"])).await
    }

    /// Has the server start again once keys were damaged as `key_type` says.
    async fn damage(&mut self, key_type: Option<DkimKeyType>) {
        self.stage.stop().await;
        self.hosted.damage(key_type).await;
        self.stage.signer = Arc::new(Signer::new(
            Arc::clone(&self.hosted.keys),
            Arc::clone(&self.hosted.alerts) as _,
        ));
        self.stage.deliver(Duration::from_secs(60));
    }

    /// The messages the peer took or refused at their end, in order.
    fn sent(&self) -> Vec<String> {
        let heard = self.stage.net.heard().into_iter();
        let bodies = heard.flat_map(|one| one.bodies);
        // As whoever takes it reads it: without the dots added on the wire.
        let read = |body: String| format!("\r\n{body}").replace("\r\n.", "\r\n")[2..].to_owned();
        bodies.map(read).collect()
    }

    /// Sends `text`, and returns it as the peer had it.
    async fn deliver(&self, text: &str) -> String {
        let number = self.stage.send(&[TO], text).await;
        let record = self.stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::Delivered);
        self.sent().pop().expect("one")
    }

    async fn look_again(&self) {
        let open: Vec<AlertKey> = self.hosted.alerts.raised().iter().map(Alert::key).collect();
        let signer = &self.stage.signer;
        let now = self.stage.clock.now_unix_ms();
        signer
            .look_again(&self.stage.scratch.store, &open, now)
            .await;
    }

    /// What `sent` has on top when its signatures are those `domain` makes now of
    /// the rest of it.
    async fn assert_signed(&self, sent: &str, domain: &str, count: usize) {
        let (signatures, rest) = split(sent);
        assert_eq!(signatures.len(), count, "{sent}");
        let signers = self.hosted.signers(domain).await;
        let now = self.stage.clock.now_unix_ms();
        let made = signatures_of([rest.as_bytes()], &name(domain), &signers, now);
        assert_eq!(signatures, made.expect("signed"));
    }

    /// How many messages left with `outcome`, as the metrics count.
    fn counted(&self, outcome: &str) -> usize {
        self.stage.counts.of(&format!("Signed({outcome})"))
    }
}

/// The signatures on top of `message`, and the rest of it.
fn split(mut message: &str) -> (Vec<String>, &str) {
    let mut signatures = Vec::new();
    while message.starts_with("DKIM-Signature:") {
        let ends = message.match_indices("\r\n").map(|(at, _)| at + 2);
        let mut ends = ends.filter(|end| !message[*end..].starts_with('\t'));
        let (signature, rest) = message.split_at(ends.next().expect("an end"));
        signatures.push(signature.to_owned());
        message = rest;
    }
    (signatures, message)
}

/// The value of the tag `name` of `signature`.
fn tag<'a>(signature: &'a str, name: &str) -> &'a str {
    let (_, value) = signature.split_once(':').expect("a field");
    let mut tags = value
        .split(';')
        .filter_map(|tag| tag.trim().split_once('='));
    tags.find(|(tag, _)| *tag == name).expect("there").1
}

fn selectors(message: &str) -> Vec<String> {
    let (signatures, _) = split(message);
    let selectors = signatures
        .iter()
        .map(|signature| tag(signature, "s").to_owned());
    selectors.collect()
}

#[tokio::test]
async fn a_message_leaves_with_a_signature_of_each_key_over_what_leaves() {
    let site = Site::start("signed").await;
    site.hosted.with_keys(DOMAIN).await;
    let sent = site.deliver(TEXT).await;
    site.assert_signed(&sent, DOMAIN, DkimKeyType::ALL.len())
        .await;
    let (signatures, rest) = split(&sent);
    assert!(rest.starts_with("Received: "), "{rest}");
    assert!(rest.ends_with(TEXT), "{rest}");
    let algorithms: Vec<&str> = signatures.iter().map(|it| tag(it, "a")).collect();
    assert_eq!(algorithms, ["rsa-sha256", "ed25519-sha256"]);
    for signature in &signatures {
        assert_eq!(tag(signature, "d"), DOMAIN);
        assert_eq!(tag(signature, "c"), "relaxed/relaxed");
        for absent in ["i=", "l=", "x=", "z=", "r="] {
            assert!(!signature.contains(&format!("; {absent}")), "{signature}");
        }
    }
    assert_eq!(site.counted("Both"), 1);
    assert_eq!(site.hosted.alerts.raised(), []);
}

#[tokio::test]
async fn an_imported_rsa_key_alone_signs_alone_and_nobody_is_told() {
    let site = Site::start("imported").await;
    site.hosted.host(DOMAIN).await;
    site.hosted
        .import(DOMAIN, "modoboa", DkimKeyType::Rsa)
        .await;
    let sent = site.deliver(TEXT).await;
    site.assert_signed(&sent, DOMAIN, 1).await;
    assert_eq!(selectors(&sent), ["modoboa"]);
    assert_eq!(site.counted("One"), 1);
    assert_eq!(site.hosted.alerts.raised(), []);
}

/// Keys that wait do not sign, and what waits itself leaves with the keys of the
/// day it leaves.
#[tokio::test]
async fn each_attempt_signs_with_the_keys_of_its_moment() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let busy = Peer::new(&["8BITMIME"]).but(move |line| {
        let is_first = line == END && first.swap(false, std::sync::atomic::Ordering::Relaxed);
        is_first.then(|| Say::Reply("451 4.3.2 later".to_owned()))
    });
    let site = Site::start_with("rotated", busy).await;
    site.hosted.with_keys(DOMAIN).await;
    site.hosted.rotate(DOMAIN).await;
    let number = site.stage.send(&[TO], TEXT).await;
    let record = site.stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Deferred);
    let old = site.hosted.signers(DOMAIN).await;
    site.hosted.confirm(DOMAIN).await;
    site.stage.elapse(outbound_retry_pause(1));
    let record = site.stage.once_not(number, DeliveryStatus::Deferred).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let sent = site.sent();
    assert_eq!(sent.len(), 2);
    let mut old: Vec<String> = old.iter().map(|it| it.selector.to_string()).collect();
    let mut with = selectors(&sent[0]);
    old.sort();
    with.sort();
    assert_eq!(with, old);
    site.assert_signed(&sent[1], DOMAIN, DkimKeyType::ALL.len())
        .await;
    assert!(selectors(&sent[1]).iter().all(|new| !old.contains(new)));
}

#[tokio::test]
async fn without_a_key_mail_leaves_unsigned_and_one_alert_is_raised() {
    const MESSAGES: usize = 100;
    let site = Site::start("no-key").await;
    site.hosted.host(DOMAIN).await;
    let mut numbers = Vec::new();
    for _ in 0..MESSAGES {
        numbers.push(site.stage.send(&[TO], TEXT).await);
    }
    for number in numbers {
        let record = site.stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::Delivered);
    }
    let sent = site.sent();
    assert_eq!(sent.len(), MESSAGES);
    assert!(sent.iter().all(|sent| split(sent).0.is_empty()));
    assert_eq!(site.counted("None"), MESSAGES);
    let alert = |has_waiting| Alert::DomainUnsigned {
        domain: name(DOMAIN),
        effect: UnsignedEffect::Leaves,
        has_waiting,
    };
    let alerts = &site.hosted.alerts;
    assert_eq!(alerts.raised(), [alert(false)], "the sink is called once");

    // What is to be done changes, and nobody has to send for it to be told.
    site.hosted.create(DOMAIN).await;
    site.look_again().await;
    assert_eq!(alerts.raised(), [alert(false), alert(true)]);
    assert_eq!(alerts.cleared(), []);
    site.hosted.confirm(DOMAIN).await;
    site.look_again().await;
    assert_eq!(
        alerts.cleared()[0],
        AlertKey::domain_unsigned(&name(DOMAIN))
    );
    assert_eq!(alerts.raised().len(), 2);
}

#[tokio::test]
async fn without_a_key_that_can_be_used_mail_waits_and_nobody_is_connected_to() {
    let mut site = Site::start("none-opens").await;
    site.hosted.with_keys(DOMAIN).await;
    site.damage(Some(DkimKeyType::Rsa)).await;
    let sent = site.deliver(TEXT).await;
    site.assert_signed(&sent, DOMAIN, 1).await;
    let alert = |effect| Alert::DomainUnsigned {
        domain: name(DOMAIN),
        effect,
        has_waiting: false,
    };
    let lacks_one = alert(UnsignedEffect::LacksOne);
    let raised = site.hosted.alerts.raised();
    assert_eq!(raised, std::slice::from_ref(&lacks_one));

    site.damage(None).await;
    site.stage.net.domain("other.example", 2, Peer::new(&[]));
    let dialed = site.stage.net.dialed().len();
    let number = site.stage.send(&["user02@other.example"], TEXT).await;
    let record = site.stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Deferred);
    let answer = record
        .events
        .iter()
        .rev()
        .find_map(|event| event.detail.answer.clone());
    assert_eq!(answer, Some(Answer::Own(OwnCause::DkimKeysUnusable)));
    assert_eq!(site.stage.net.dialed().len(), dialed);
    let rows = attempts(&site.stage.scratch.store, peers::delivery(number)).await;
    assert_eq!(rows.expect("read"), []);
    let waits = alert(UnsignedEffect::Waits);
    assert_eq!(site.hosted.alerts.raised(), [lacks_one, waits]);

    site.hosted.rotate(DOMAIN).await;
    site.hosted.confirm(DOMAIN).await;
    site.stage.elapse(outbound_retry_pause(1));
    let record = site.stage.once_not(number, DeliveryStatus::Deferred).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let sent = site.sent().pop().expect("one");
    site.assert_signed(&sent, DOMAIN, DkimKeyType::ALL.len())
        .await;
    let key = AlertKey::domain_unsigned(&name(DOMAIN));
    assert!(
        site.hosted.alerts.cleared().contains(&key),
        "its mail tells"
    );
}

/// Nobody has to send for the alert to go.
#[tokio::test]
async fn a_key_that_takes_the_place_of_the_one_that_was_lost_ends_the_alert() {
    let mut site = Site::start("lacks-one").await;
    site.hosted.with_keys(DOMAIN).await;
    site.damage(Some(DkimKeyType::Ed25519)).await;
    let sent = site.deliver(TEXT).await;
    site.assert_signed(&sent, DOMAIN, 1).await;
    site.hosted.rotate(DOMAIN).await;
    site.look_again().await;
    assert_eq!(site.hosted.alerts.cleared(), []);
    let has_waiting = |alert: &Alert| match alert {
        Alert::DomainUnsigned {
            effect: UnsignedEffect::LacksOne,
            has_waiting,
            ..
        } => *has_waiting,
        other => panic!("{other:?}"),
    };
    let raised = site.hosted.alerts.raised();
    let raised: Vec<bool> = raised.iter().map(has_waiting).collect();
    assert_eq!(raised, [false, true]);
    site.hosted.confirm(DOMAIN).await;
    site.look_again().await;
    let key = AlertKey::domain_unsigned(&name(DOMAIN));
    assert_eq!(site.hosted.alerts.cleared().last(), Some(&key));
}

/// The command the alert names repairs it, and what it gives up without having
/// read it is in the log.
#[tokio::test]
async fn a_rotation_takes_the_place_of_keys_this_server_cannot_read() {
    let mut site = Site::start("unreadable").await;
    site.hosted.with_keys(DOMAIN).await;
    site.stage.stop().await;
    site.hosted.make_unreadable().await;
    let (lines, _guards) = logs::Lines::capture();
    site.hosted.rotate(DOMAIN).await;
    let logged = lines.take();
    assert!(!logged.contains("its private key deleted"), "{logged}");
    site.hosted.confirm(DOMAIN).await;
    let logged = lines.take();
    let gone = logged.lines();
    let gone = gone.filter(|line| {
        line.contains("retired, and its private key deleted") && line.contains("selector=\"a_")
    });
    assert_eq!(gone.count(), DkimKeyType::ALL.len(), "{logged}");
    assert_eq!(
        site.hosted.signers(DOMAIN).await.len(),
        DkimKeyType::ALL.len()
    );

    site.hosted.rotate(DOMAIN).await;
    site.hosted.make_unreadable().await;
    lines.take();
    site.hosted.discard(DOMAIN).await;
    let logged = lines.take();
    let gone = logged.lines().filter(|line| line.contains("was deleted"));
    assert_eq!(gone.count(), DkimKeyType::ALL.len(), "{logged}");
}

/// The mail goes as it came, and a domain that comes back is told of again.
#[tokio::test]
async fn the_mail_of_a_removed_domain_leaves_unsigned_and_raises_nothing() {
    let site = Site::start("removed").await;
    site.hosted.with_keys(DOMAIN).await;
    site.hosted.remove(DOMAIN).await;
    let sent = site.deliver(TEXT).await;
    assert!(sent.starts_with("Received: "), "{sent}");
    assert_eq!(site.hosted.alerts.raised(), []);
    assert_eq!(site.counted("None"), 1);

    site.hosted.host(DOMAIN).await;
    site.deliver(TEXT).await;
    assert_eq!(site.hosted.alerts.raised().len(), 1);
    site.hosted.remove(DOMAIN).await;
    site.look_again().await;
    let cleared = site.hosted.alerts.cleared();
    assert_eq!(
        cleared.last(),
        Some(&AlertKey::domain_unsigned(&name(DOMAIN)))
    );
    site.hosted.host(DOMAIN).await;
    site.deliver(TEXT).await;
    assert_eq!(site.hosted.alerts.raised().len(), 2);
}

#[tokio::test]
async fn the_domain_is_that_of_the_author_in_the_form_the_dns_has() {
    let site = Site::start("author").await;
    let wide = "b\u{fc}cher.example";
    site.hosted.with_keys(DOMAIN).await;
    site.hosted.with_keys(wide).await;
    for (from, domain) in [
        ("User01 <user01@EXAMPLE.ORG>", Some(DOMAIN)),
        ("user01@B\u{fc}cher.example", Some("xn--bcher-kva.example")),
        // Its envelope is from a Hosted domain, and so is the one above it.
        ("user01@example.com", None),
        ("user01@news.example.org", None),
        ("user01@example.org, user02@example.org", None),
    ] {
        let text = format!("From: {from}\r\n\r\nhello\r\n");
        let sent = site.deliver(&text).await;
        match domain {
            Some(domain) => {
                site.assert_signed(&sent, domain, DkimKeyType::ALL.len())
                    .await;
                assert_eq!(tag(&split(&sent).0[0], "d"), domain);
            }
            None => assert_eq!(split(&sent).0, [] as [String; 0], "{from}"),
        }
    }
    assert_eq!(site.hosted.alerts.raised(), []);
}

/// What is read by pieces from a file is what is sent.
#[tokio::test]
async fn a_long_message_is_signed_as_it_leaves() {
    let site = Site::start("long").await;
    site.hosted.with_keys(DOMAIN).await;
    let lines = "..a line  with\tblanks \r\n\r\n".repeat(OUTBOUND_PIECE_BYTES / 4);
    let text = format!("{TEXT}{lines}");
    let sent = site.deliver(&text).await;
    assert!(sent.ends_with(&text));
    site.assert_signed(&sent, DOMAIN, DkimKeyType::ALL.len())
        .await;
}

/// The keys cannot be read: nothing says that the domain has none.
#[tokio::test]
async fn a_store_that_fails_has_the_mail_wait() {
    let site = Site::start("fails").await;
    site.hosted.host(DOMAIN).await;
    let store = &site.stage.scratch.store;
    let gone = store.tamper(DatabaseName::Global, "ALTER TABLE dkim_keys RENAME TO gone");
    gone.await.expect("renamed");
    let number = site.stage.send(&[TO], TEXT).await;
    let record = site.stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Deferred);
    assert!(site.stage.net.dialed().is_empty());
    assert_eq!(site.hosted.alerts.raised(), []);
}
