//! Mail that comes back to the return paths of a server that runs as a process:
//! reports made up here, and those of the Postfix of the end-to-end harness.

use std::collections::BTreeSet;

use tabellarius_identity::BounceKeys;
use tabellarius_queue::{AttemptResult, DeliveryStatus, Outbound, OwnCause};
use tabellarius_smtp::BounceOutcome;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::id::DeliveryId;

use super::super::submission::{self, Desk};
use super::sent::{LOG, OVER_TLS, let_it_leave, queue, read, records, taken, text_of};
use super::*;

fn delivery(number: u64) -> DeliveryId {
    DeliveryId::from_allocated(NonZeroU64::new(number).expect("from 1"))
}

/// Has every message of `site`, whose server does not run, delivered as far as it
/// knows.
fn deliver_all(site: &Site) {
    current_thread().block_on(async {
        let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
        let outbound = Outbound::new(Arc::new(SystemClock));
        let now = SystemClock.now_unix_ms();
        loop {
            let claim = outbound.claim(&store, now, &BTreeSet::new()).await;
            let Some(claim) = claim.expect("read") else {
                break;
            };
            let recipients = claim.recipients.iter();
            let answer = tabellarius_queue::Answer::Own(OwnCause::NotReached);
            let delivered = AttemptResult::Delivered(answer);
            let results = recipients.map(|one| (one.delivery, delivered.clone()));
            let results = results.collect();
            let finished = outbound.finish(&store, &claim, now, results).await;
            finished.expect("recorded");
        }
        store.close().await.expect("closed");
    });
    site.hand_over();
}

/// The tokens the server of `site`, which does not run, makes for the deliveries
/// `numbers`.
fn tokens<const COUNT: usize>(site: &Site, numbers: [u64; COUNT]) -> [BounceToken; COUNT] {
    let site = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::new(SystemClock)).await;
        let keys = BounceKeys::load(&store, SystemClock.now_unix_ms()).await;
        let keys = keys.expect("loaded");
        let tokens = numbers.map(|number| {
            let token = keys
                .token(&store, delivery(number))
                .expect("the store is open");
            token.expect("a key signs")
        });
        store.close().await.expect("closed");
        tokens
    })
}

/// The codes the server at `address` gives a peer that brings `text` from nobody
/// to `to`: of the recipient, and of the message.
fn bring(address: SocketAddr, to: &str, text: &str) -> [String; 2] {
    let mut stream = TcpStream::connect_timeout(&address, harness::PATIENCE).expect("connected");
    stream
        .set_read_timeout(Some(harness::PATIENCE))
        .expect("set");
    let said = format!(
        "EHLO relay.example.net\r\nMAIL FROM:<>\r\nRCPT TO:<{to}>\r\nDATA\r\n{text}\r\n.\r\nQUIT\r\n"
    );
    stream.write_all(said.as_bytes()).expect("sent");
    let mut heard = String::new();
    // A peer that says more than is taken may be cut.
    let _ = stream.read_to_string(&mut heard);
    let replies = heard.lines().filter(|line| line.get(3..4) == Some(" "));
    let codes: Vec<&str> = replies.map(|line| &line[..3]).collect();
    // The greeting, `EHLO`, `MAIL`, then the recipient, `DATA` and its end.
    match codes[3..] {
        ["250", "354", end, ..] => ["250".to_owned(), end.to_owned()],
        [recipient, data, ..] => [recipient.to_owned(), data.to_owned()],
        _ => panic!("{heard}"),
    }
}

fn report(address: &str) -> String {
    format!(
        "Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n\
         --b\r\nContent-Type: message/delivery-status\r\n\r\n\
         Reporting-MTA: dns; relay.example.net\r\n\r\n\
         Final-Recipient: rfc822; {address}\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n--b--"
    )
}

/// Brings each bounce nobody made up here, and looks at what it is refused for.
/// `tokens` are those of a delivery to `recipient`, and of one there never was.
fn bring_forged(smtp: SocketAddr, domain: &str, recipient: &str, tokens: [&BounceToken; 2]) {
    let [known, unknown] = tokens;
    let version = known.key_version();
    let signed = |version| BounceToken::signed(version, delivery(1), |_| [7; 16]);
    for token in [signed(version), signed(version + 1), *unknown] {
        let heard = bring(smtp, &format!("{token}@{domain}"), &report(recipient));
        assert_eq!(heard, ["550", "554"]);
    }
    let other = report(&format!("not-{recipient}"));
    let heard = bring(smtp, &format!("{known}@{domain}"), &other);
    assert_eq!(heard, ["250", "250"]);
}

fn counted(server: &Server, outcome: BounceOutcome) -> usize {
    let (status, metrics) = server.request("GET", "/metrics").expect("answered");
    assert_eq!(status, 200);
    let name = outcome.name();
    let line = format!("tabellarius_bounces_total{{outcome=\"{name}\"}} ");
    let mut counts = metrics
        .lines()
        .filter_map(|known| known.strip_prefix(&line));
    counts
        .next()
        .map_or(0, |count| count.parse().expect("a count"))
}

#[test]
fn a_bounce_reaches_its_record_and_a_forged_one_does_not() {
    let site = Site::new();
    let smtp = free_address();
    site.configure(&listener("smtp", smtp));
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    submission::add_the_shop(&site);
    let shown = site.administer(&["bounce-key", "show"]);
    assert!(shown.starts_with("key 1, created "), "{shown}");
    assert!(shown.ends_with(": signs\n"), "{shown}");
    server.stop();

    site.take_back();
    let recipients = [1, 2, 3].map(|number| format!("user0{number}@elsewhere.example"));
    queue(&site, &recipients, |number| text_of(number, 1));
    site.take_back();
    deliver_all(&site);
    let [first, second, third, unknown] = tokens(&site, [1, 2, 3, 99]);

    let server = breakable_server(&site, None);
    let to = |token: &BounceToken| format!("{token}@{DOMAIN}");
    let heard = bring(smtp, &to(&first), &report(&recipients[0]));
    assert_eq!(heard, ["250", "250"]);
    bring_forged(smtp, DOMAIN, &recipients[1], [&second, &unknown]);
    let rotated = site.administer(&["bounce-key", "rotate", "--reason", "a test"]);
    assert_eq!(rotated.lines().count(), 2, "{rotated}");
    assert!(rotated.contains("bounces taken until "), "{rotated}");
    // What the key before signed is taken for a while.
    let heard = bring(smtp, &to(&third), &report(&recipients[2]));
    assert_eq!(heard, ["250", "250"]);
    for &outcome in BounceOutcome::ALL {
        let expected = match outcome {
            BounceOutcome::Attributed => 2,
            BounceOutcome::Forged
            | BounceOutcome::UnknownKey
            | BounceOutcome::UnknownRecord
            | BounceOutcome::AnotherRecipient => 1,
            _ => 0,
        };
        assert_eq!(counted(&server, outcome), expected, "{outcome:?}");
    }
    let list = ["sending-identity", "suppression", "list", submission::SHOP];
    let list = site.administer(&list);
    for (recipient, is_there) in recipients.iter().zip([true, false, true]) {
        assert_eq!(list.contains(recipient), is_there, "{list}");
    }
    let log = server.stop();
    assert!(!log.contains("elsewhere"), "{log}");
    assert_eq!(log.matches("bounce received").count(), 3, "{log}");

    let found = records(&site, recipients.len() as u64);
    let statuses: Vec<_> = found.iter().map(|(record, _)| record.status).collect();
    let expected = [
        DeliveryStatus::BouncedAsync,
        DeliveryStatus::Delivered,
        DeliveryStatus::BouncedAsync,
    ];
    assert_eq!(statuses, expected);
}

/// The domain whose mail exchanger is the host of these tests.
const LETTERS: &str = "letters.test";

/// Postfix takes the message, gives it to a program that fails, and sends its
/// report to the return path by the MX record of its domain.
#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn a_message_another_server_took_and_gave_up_bounces_to_its_record() {
    let site = Site::new();
    let smtp = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 25));
    let desk = Desk::open(&site, &listener("smtp", smtp));
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", LETTERS]);
    let sender = format!("shop@{LETTERS}");
    let secret = submission::add_the_shop_sending_as(&site, &sender);
    let_it_leave(&site);
    let recipients = [format!("gone@{OVER_TLS}"), format!("user01@{OVER_TLS}")];
    let before = read(LOG).len();
    current_thread().block_on(async {
        let mut client = desk.dial_starttls().await.expect("a client");
        let signed_in = client.sign_in(submission::SHOP, &secret).await;
        let signed_in = signed_in.expect("an answer");
        assert!(signed_in.starts_with("235 "), "{signed_in}");
        for recipient in &recipients {
            for line in [
                format!("MAIL FROM:<{sender}>\r\n"),
                format!("RCPT TO:<{recipient}>\r\n"),
            ] {
                let answer = client.say(&line).await.expect("an answer");
                assert!(answer.starts_with("250 "), "{answer}");
            }
            let answer = client.say("DATA\r\n").await.expect("an answer");
            assert!(answer.starts_with("354 "), "{answer}");
            let text = format!("From: {sender}\r\nSubject: An order\r\n\r\nA text\r\n.\r\n");
            let stored = client.say(&text).await.expect("an answer");
            assert!(stored.starts_with("250 "), "{stored}");
        }
    });
    // One that came before the answer was recorded comes again.
    wait_until("the bounce is here", || {
        let log = server.log();
        let mut bounces = log.lines().filter(|line| line.contains("bounce received"));
        bounces.any(|line| line.contains(BounceOutcome::Attributed.name()))
    });
    wait_until("the other one is taken", || {
        !taken(LOG, before).is_empty() && server.log().matches("delivery tried").count() >= 2
    });
    server.stop();

    let found = records(&site, 2);
    let (bounced, _) = &found[0];
    assert_eq!(bounced.status, DeliveryStatus::BouncedAsync, "{bounced:?}");
    let report = bounced
        .events
        .last()
        .and_then(|event| event.detail.report.as_ref());
    let report = report.expect("a report");
    assert_eq!(report.reporting_host.as_deref(), Some("peer.test"));
    assert_eq!(report.status.map(|status| status.class), Some(5));
    assert!(!report.is_another_address);
    assert_eq!(found[1].0.status, DeliveryStatus::Delivered);

    let [second, unknown] = tokens(&site, [2, 99]);
    let mut server = site.serve();
    server.wait_ready();
    let smtp = SocketAddr::from((Ipv4Addr::LOCALHOST, 25));
    bring_forged(smtp, LETTERS, &recipients[1], [&second, &unknown]);
    server.stop();
    let again: Vec<_> = records(&site, 2).into_iter().map(|(one, _)| one).collect();
    let found: Vec<_> = found.into_iter().map(|(one, _)| one).collect();
    assert_eq!(again, found);
}
