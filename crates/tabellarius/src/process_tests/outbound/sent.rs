//! Mail that leaves for another mail server in wide use, the Postfix of the
//! end-to-end harness, at addresses of a range of the documentation: one that
//! offers TLS, one that does not, one whose certificate is as an MTA-STS policy
//! asks, one that has TLS 1.1 alone, and the first behind a middlebox. The tests of
//! `smtp` are their own servers.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::num::NonZeroU64;

use tabellarius_admin::{DkimKeyView, DkimRecordView};
use tabellarius_queue::{
    Answer, AppliedPolicy, AttemptDetail, DeliveryRecord, DeliveryStatus, Envelope, FallbackCause,
    Findings, OutboundMessage, OutboundRecipient, OwnCause, PolicyMode, Protection, Recipient,
    Route, Source, TlsFailureKind, TlsRequirement, TlsWay, attempts, delivery_record, submit,
};
use tabellarius_store::DatabaseName;
use tabellarius_types::clock::DAY_MS;
use tabellarius_types::dkim::{DkimKeyType, DkimRecord, Selector};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{OUTBOUND_HANDSHAKE_TIMEOUT, OUTBOUND_RETRY_PAUSES};
use tabellarius_types::sending::SendingIdentityType;

use super::super::inbound::mail_in;
use super::super::submission::{self, Desk};
use super::*;
use crate::admin_client::DkimKeyReport;

/// The logs of the mail servers of the harness.
pub(super) const LOG: &str = "TABELLARIUS_E2E_PEER_LOG";
const PLAIN_LOG: &str = "TABELLARIUS_E2E_PLAIN_LOG";
const CHECKED_LOG: &str = "TABELLARIUS_E2E_CHECKED_LOG";
const OLD_LOG: &str = "TABELLARIUS_E2E_OLD_LOG";
/// What another verifier finds of the signatures of the mail for [`VERIFIED`].
pub(super) const DKIM_LOG: &str = "TABELLARIUS_E2E_DKIM_LOG";
pub(super) const VERIFIED: &str = "verified@over-tls.test";
/// The Hosted domain whose zone takes updates, on each of these nameservers.
pub(super) const AUTHOR_DOMAIN: &str = "late.test";
const ITS_NAMESERVERS: [&str; 2] = ["10.253.53.53", "10.253.53.54"];
/// The domains they take mail for.
pub(super) const OVER_TLS: &str = "over-tls.test";
const PLAIN: &str = "plain.test";

/// How long mail may take whose first handshake nobody answers, and the one that
/// follows it.
pub(super) const A_HANDSHAKE_LATER: Duration =
    Duration::from_secs(harness::PATIENCE.as_secs() + OUTBOUND_HANDSHAKE_TIMEOUT.as_secs());

/// A message of `lines` lines, whose id has `number`.
pub(super) fn text_of(number: usize, lines: usize) -> String {
    format!(
        "From: sender@example.com\r\nMessage-ID: <{number}@sent.example>\r\n\
         Subject: hello\r\n\r\n{}",
        ".0123456789 a line that begins with a dot\r\n".repeat(lines)
    )
}

/// Queues for each of `recipients` the message `text` gives for its place, and
/// nothing else has the store then.
pub(super) fn queue(site: &Site, recipients: &[String], text: impl Fn(usize) -> String) {
    queue_of(site, SendingIdentityType::Transactional, recipients, text);
}

/// The same of the first Sending identity there is, which sends mail of `kind`.
pub(super) fn queue_of(
    site: &Site,
    kind: SendingIdentityType,
    recipients: &[String],
    text: impl Fn(usize) -> String,
) {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    runtime.block_on(async {
        let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
        for (number, address) in recipients.iter().enumerate() {
            let text = text(number);
            let now = SystemClock.now_unix_ms();
            let recipient = Recipient {
                address: address.clone(),
                notify: None,
                original: None,
            };
            let message = OutboundMessage {
                source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
                kind,
                envelope: Envelope {
                    peer: std::net::Ipv4Addr::new(192, 0, 2, 10).into(),
                    hello: String::new(),
                    client: OriginalClient::default(),
                    received_id: String::new(),
                    received: vec!["by mail.example.com".to_owned()],
                    size: text.len() as u64,
                    sender: Some("sender@example.com".to_owned()),
                    smtputf8: false,
                    returned: None,
                    id: None,
                    recipients: Vec::new(),
                },
                recipients: vec![OutboundRecipient {
                    recipient,
                    route: Route::External,
                }],
                findings: Findings::default(),
                tls: TlsRequirement::Opportunistic,
                submitted_at_unix_ms: now,
                expires_at_unix_ms: now + 5 * DAY_MS,
                body: move || Cursor::new(text.clone().into_bytes()),
            };
            let system = Actor::new(Principal::System);
            let queued = submit(&store, system, message, |_, batch| {
                store.submit(DatabaseName::Queue, batch)
            });
            queued.await.expect("queued");
        }
        store.close().await.expect("closed");
    });
    site.hand_over();
}

/// Turns sending on, whatever did not pass on a network without the Internet.
pub(super) fn let_it_leave(site: &Site) {
    let (_, refused) = enable(site, &[]);
    let refused = refused.expect_err("the harness is not the Internet");
    let options = refused.split('`');
    let options = options.clone().find(|part| part.starts_with("--override"));
    let options: Vec<&str> = options.expect("the options").split(' ').collect();
    let (_, enabled) = enable(site, &[&options[..], &["--reason", "a test"]].concat());
    enabled.expect("enabled");
}

/// What a log of the harness says of each message it was given since `from`: how
/// many times it was taken whole, by its id.
pub(super) fn taken(log: &str, from: usize) -> BTreeMap<String, usize> {
    let log = &read(log)[from..];
    let mut ids = BTreeMap::new();
    let mut taken = BTreeMap::new();
    for line in log.lines() {
        let Some((_, said)) = line.split_once("]: ") else {
            continue;
        };
        let Some((queue_id, what)) = said.split_once(": ") else {
            continue;
        };
        if let Some(id) = what.strip_prefix("message-id=") {
            ids.insert(queue_id.to_owned(), id.to_owned());
        } else if what.contains(" status=sent ")
            && let Some(id) = ids.get(queue_id)
        {
            *taken.entry(id.clone()).or_default() += 1;
        }
    }
    taken
}

pub(super) fn read(log: &str) -> String {
    let path = std::env::var(log).expect("the log of a mail server");
    let log = std::fs::read(path).expect("read");
    String::from_utf8_lossy(&log).into_owned()
}

/// The first `count` Delivery records of a server that ended, each with where
/// its attempts went.
pub(super) fn records(site: &Site, count: u64) -> Vec<(DeliveryRecord, Vec<AttemptDetail>)> {
    let site = copy_of(site);
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    runtime.block_on(async {
        // Those of every server here.
        let store = open_store(&site, test_registries(), Arc::new(SystemClock)).await;
        let mut records = Vec::new();
        for number in 1..=count {
            let id = DeliveryId::from_allocated(NonZeroU64::new(number).expect("from 1"));
            let record = delivery_record(&store, id).await.expect("read");
            let tried = attempts(&store, id).await.expect("read").into_iter();
            let details = tried.map(|attempt| attempt.detail);
            records.push((record.expect("there"), details.collect()));
        }
        store.close().await.expect("closed");
        records
    })
}

fn code(record: &DeliveryRecord) -> u16 {
    let answers = record.events.iter().rev();
    let mut answers = answers.filter_map(|event| event.detail.answer.as_ref());
    match answers.next() {
        Some(Answer::Reply(reply)) => reply.code,
        other => panic!("{other:?}"),
    }
}

#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn mail_leaves_over_tls_and_without_and_each_recipient_has_its_answer() {
    let site = Site::new();
    let recipients = [
        format!("user01@{OVER_TLS}"),
        format!("user01@{PLAIN}"),
        format!("refused@{OVER_TLS}"),
        format!("deferred@{OVER_TLS}"),
    ];
    queue(&site, &recipients, |number| text_of(number, 20_000));
    let (before, plain_before) = (read(LOG).len(), read(PLAIN_LOG).len());
    // This same server, which also shows its metrics. It asks the nameserver of
    // the harness too.
    let resolv_conf = site.config().with_file_name("resolv.conf");
    std::fs::copy("/etc/resolv.conf", resolv_conf).expect("copied");
    let server = breakable_server(&site, None);
    let_it_leave(&site);
    wait_until("every recipient has an answer", || {
        server.log().matches("delivery tried").count() >= recipients.len()
    });
    for (log, from, id) in [(LOG, before, 0), (PLAIN_LOG, plain_before, 1)] {
        let id = format!("<{id}@sent.example>");
        wait_until("the other server has it", || {
            taken(log, from) == BTreeMap::from([(id.clone(), 1)])
        });
    }
    let (status, metrics) = server.request("GET", "/metrics").expect("answered");
    assert_eq!(status, 200);
    assert!(metrics.contains("outbound_recipients"), "{metrics}");
    let refused = &recipients[2];
    let found = site.administer(&["delivery", "search", "--recipient", refused]);
    assert_eq!(found.lines().count(), 1, "{found}");
    assert!(found.contains("  bounced-sync  "), "{found}");
    let id = found.split("  ").next().expect("an id");
    // The servers of an attempt are written once it is over for every recipient,
    // which is after the result of each.
    let show = || site.administer(&["delivery", "show", id]);
    wait_until("the record has the attempt", || {
        show().contains("  attempt 1: ")
    });
    let shown = show();
    assert!(!shown.contains("not on record"), "{shown}");
    for says in [
        "    connection: TLSv1.",
        "    policy: none\n",
        " to RCPT TO: 550 ",
        "  bounced-sync after attempt 1\n",
    ] {
        assert!(shown.contains(says), "{says}: {shown}");
    }
    // Which has no address either: `stop` looks.
    let log = server.stop() + &metrics;
    super::bounced::assert_nobody_is_named(&site, &log, &recipients);
    for domain in [OVER_TLS, PLAIN, "sender", "refused@", "198.51.100"] {
        assert!(!log.contains(domain), "{domain}: {log}");
    }

    let found = records(&site, recipients.len() as u64);
    let expected = [
        (DeliveryStatus::Delivered, 250, true),
        (DeliveryStatus::Delivered, 250, false),
        (DeliveryStatus::BouncedSync, 550, true),
        (DeliveryStatus::Deferred, 450, true),
    ];
    for ((record, tried), (status, answered, is_over_tls)) in found.iter().zip(expected) {
        assert_eq!((record.status, code(record)), (status, answered));
        let [detail] = &tried[..] else {
            panic!("{tried:?}");
        };
        assert_eq!(detail.policy, AppliedPolicy::None);
        let protection = &detail.protection;
        let is_as_offered = match protection {
            Protection::Tls { .. } => is_over_tls,
            Protection::Plaintext(_) => !is_over_tls,
            _ => false,
        };
        assert!(is_as_offered, "{protection:?}");
    }
}

/// The name and the strings of each record in what the command shows of keys.
fn zone_records(shown: &str) -> Vec<(&str, Vec<&str>)> {
    let lines = shown.lines().filter_map(|line| {
        let line = line.trim_start().strip_prefix("zone ")?.trim_start();
        let (name, strings) = line.split_once(' ')?;
        let strings = strings.split('"').skip(1).step_by(2);
        Some((name.trim_end_matches('.'), strings.collect()))
    });
    lines.collect()
}

/// The harness has the records the command shows, and not those of its root.
#[test]
fn the_records_are_found_in_what_the_command_shows() {
    let selector = Selector::parse("s1").expect("a selector");
    let domain = DomainName::parse(AUTHOR_DOMAIN).expect("a name");
    let text = format!("v=DKIM1; k=rsa; p={}", "a".repeat(400));
    let record = DkimRecord::new(&selector, &domain, text).expect("short");
    let view = DkimKeyView {
        selector: selector.to_string(),
        key_type: DkimKeyType::Rsa.to_string(),
        bits: 2_048,
        state: "waiting".to_owned(),
        usable: true,
        created_at_unix_ms: 0,
        record_until_unix_ms: None,
        record: DkimRecordView {
            name: record.name().to_owned(),
            strings: Vec::new(),
            value: record.value().to_owned(),
            line: record.line(),
        },
    };
    let shown = DkimKeyReport(&[view]).to_string();
    let strings: Vec<&str> = record.strings().into_iter().collect();
    assert!(strings.len() > 1, "{shown}");
    assert_eq!(zone_records(&shown), [(record.name(), strings)], "{shown}");
}

/// Publishes the records of the keys of [`AUTHOR_DOMAIN`] as the command shows
/// them for a zone, in the place of those an earlier test left: the selectors are of
/// the day.
pub(super) fn publish_its_keys(site: &Site) {
    let shown = site.administer(&["dkim", "show", AUTHOR_DOMAIN]);
    let mut published = 0;
    for (name, strings) in zone_records(&shown) {
        for server in ITS_NAMESERVERS {
            let status = std::process::Command::new("perl")
                .args(["/sut/publish.pl", server, AUTHOR_DOMAIN, name])
                .args(&strings)
                .status();
            assert!(status.expect("perl runs").success(), "{name} at {server}");
        }
        published += 1;
    }
    assert_eq!(published, DkimKeyType::ALL.len(), "{shown}");
}

/// Another verifier than that of the server, in another mail server, over what
/// came through the queue, over the network and through that server's own queue.
#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn another_verifier_passes_each_signature_of_what_leaves() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", AUTHOR_DOMAIN]);
    site.administer(&["dkim", "create", AUTHOR_DOMAIN]);
    publish_its_keys(&site);
    site.administer(&["dkim", "confirm", AUTHOR_DOMAIN]);
    server.stop();

    let texts = [
        "From: user01@late.test\r\nSubject: hello\r\nMessage-ID: <0@late.test>\r\n\r\n.\r\nhello\r\n",
        "From: \"Ann\"\r\n\t<user01@LATE.TEST>\r\nSubject:  a \t b\r\n c \r\nTo: a@example.net\r\n\
         Message-ID: <1@late.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain;\r\n charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n\u{e9}t\u{e9}  \t \r\n\r\n\r\n",
        // No body.
        "From: user01@late.test\r\nMessage-ID: <2@late.test>\r\n\r\n",
    ];
    site.take_back();
    let before = read(DKIM_LOG).len();
    queue(&site, &[(); 3].map(|()| VERIFIED.to_owned()), |number| {
        texts[number].to_owned()
    });
    let mut server = site.serve();
    server.wait_ready();
    let_it_leave(&site);
    let verified = || {
        let log = read(DKIM_LOG).split_off(before);
        let mut lines: Vec<String> = log.lines().map(str::to_owned).collect();
        lines.sort();
        lines
    };
    let expected: Vec<String> = (0..texts.len())
        .flat_map(|number| {
            ["ed25519-sha256", "rsa-sha256"]
                .map(|algorithm| format!("<{number}@late.test> {AUTHOR_DOMAIN} {algorithm} pass"))
        })
        .collect();
    wait_until("the other verifier saw each signature", || {
        verified().len() >= expected.len()
    });
    server.stop();
    assert_eq!(verified(), expected);
}

#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn what_an_application_submits_reaches_an_account_and_another_server() {
    let site = Site::new();
    let desk = Desk::open(&site, "");
    let before = read(LOG).len();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let account = printed_id(&site.administer(&["account", "create", USER]));
    let secret = submission::add_the_shop(&site);
    let_it_leave(&site);
    let elsewhere = format!("user01@{OVER_TLS}");
    current_thread().block_on(async {
        let mut client = desk.dial_starttls().await.expect("a client");
        let signed_in = client.sign_in(submission::SHOP, &secret).await;
        let signed_in = signed_in.expect("an answer");
        assert!(signed_in.starts_with("235 "), "{signed_in}");
        let begun = client.begin(&[USER, &elsewhere]).await;
        begun.expect("both recipients are taken");
        let stored = client.say(&submission::message("An order")).await;
        let stored = stored.expect("an answer");
        assert!(stored.starts_with("250 "), "{stored}");
    });
    wait_until("the other server has it", || !taken(LOG, before).is_empty());
    server.stop();

    let mail = mail_in(&site.data(), account);
    let [text] = &mail[..] else {
        panic!("{mail:?}");
    };
    assert!(text.contains("\r\nSubject: An order\r\n"), "{text}");
    let ids = text
        .lines()
        .filter_map(|line| line.strip_prefix("Message-ID: "));
    // The server gave it its id, so this one is no other message.
    let ids: BTreeMap<_, _> = ids.map(|id| (id.to_owned(), 1)).collect();
    assert_eq!(taken(LOG, before), ids);
}

/// The domains of the zone that have an MTA-STS policy, with the mail servers
/// that are told of beside it.
#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn mail_is_held_to_the_policies_of_the_domains() {
    struct Case {
        domain: &'static str,
        mode: PolicyMode,
        /// The log of the server that has the message. None when it waits.
        taken_by: Option<&'static str>,
        /// Of each server, in their order, what failed there.
        failures: &'static [Option<TlsFailureKind>],
    }
    let cases = [
        Case {
            domain: "enforced.test",
            mode: PolicyMode::Enforce,
            taken_by: Some(CHECKED_LOG),
            failures: &[None],
        },
        Case {
            domain: "unnamed.test",
            mode: PolicyMode::Enforce,
            taken_by: Some(CHECKED_LOG),
            failures: &[Some(TlsFailureKind::ValidationFailure), None],
        },
        Case {
            domain: "mistaken.test",
            mode: PolicyMode::Enforce,
            taken_by: None,
            failures: &[Some(TlsFailureKind::CertificateNotTrusted)],
        },
        Case {
            domain: "untls.test",
            mode: PolicyMode::Enforce,
            taken_by: None,
            failures: &[Some(TlsFailureKind::StartTlsNotSupported)],
        },
        Case {
            domain: "tested.test",
            mode: PolicyMode::Testing,
            taken_by: Some(PLAIN_LOG),
            failures: &[Some(TlsFailureKind::StartTlsNotSupported)],
        },
    ];
    let site = Site::new();
    let recipients: Vec<String> = cases
        .iter()
        .map(|case| format!("user01@{}", case.domain))
        .collect();
    queue(&site, &recipients, |number| text_of(number, 20));
    let from = [LOG, PLAIN_LOG, CHECKED_LOG].map(|log| (log, read(log).len()));
    let mut server = site.serve();
    server.wait_ready();
    let_it_leave(&site);
    wait_until("every recipient has an answer", || {
        server.log().matches("delivery tried").count() >= recipients.len()
    });
    for (log, from) in from {
        let here = cases.iter().enumerate();
        let here = here.filter(|(_, case)| case.taken_by == Some(log));
        let expected: BTreeMap<String, usize> = here
            .map(|(number, _)| (format!("<{number}@sent.example>"), 1))
            .collect();
        wait_until("the other server has it", || {
            taken(log, from).len() >= expected.len()
        });
        assert_eq!(taken(log, from), expected, "{log}");
    }
    let log = server.stop();
    for case in &cases {
        assert!(!log.contains(case.domain), "{}: {log}", case.domain);
    }

    let found = records(&site, recipients.len() as u64);
    for (case, (record, tried)) in cases.iter().zip(&found) {
        let domain = case.domain;
        match case.taken_by {
            Some(_) => assert_eq!(record.status, DeliveryStatus::Delivered, "{domain}"),
            None => {
                assert_eq!(record.status, DeliveryStatus::Deferred, "{domain}");
                let answers = record.events.iter().rev();
                let mut answers = answers.filter_map(|event| event.detail.answer.as_ref());
                let waits_for = Answer::Own(OwnCause::MtaStsUnmet);
                assert_eq!(answers.next(), Some(&waits_for), "{domain}");
            }
        }
        let failures: Vec<_> = tried
            .iter()
            .map(|detail| detail.failure.as_ref().map(|failure| failure.kind))
            .collect();
        assert_eq!(failures, case.failures, "{domain}");
        for detail in tried {
            let applied = AppliedPolicy::MtaSts {
                domain: domain.to_owned(),
                id: "1".to_owned(),
                mode: case.mode,
            };
            assert_eq!(detail.policy, applied, "{domain}");
            assert_eq!(detail.policy_failure, None, "{domain}");
        }
    }
}

/// Each message goes out as the first one taught: the second one is sent once the
/// first is there.
#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn mail_finds_its_way_where_the_first_handshake_fails() {
    struct Case {
        domain: &'static str,
        /// The log of the server that has the messages. None when they wait.
        taken_by: Option<&'static str>,
        /// What the connections for each message were made with.
        ways: [&'static [TlsWay]; 2],
    }
    const TO_CLASSICAL: TlsWay = TlsWay::Classical(FallbackCause::Failure);
    const TO_PLAINTEXT: TlsWay = TlsWay::Plaintext(FallbackCause::Failure);
    let cases = [
        // A middlebox drops the long first message.
        Case {
            domain: "boxed.test",
            taken_by: Some(LOG),
            ways: [
                &[TlsWay::Offered, TO_CLASSICAL],
                &[TlsWay::Classical(FallbackCause::Memory)],
            ],
        },
        // TLS 1.1 alone.
        Case {
            domain: "old-tls.test",
            taken_by: Some(OLD_LOG),
            ways: [
                &[TlsWay::Offered, TO_PLAINTEXT],
                &[TlsWay::Plaintext(FallbackCause::Memory)],
            ],
        },
        // The same server, under a policy that is enforced. What is remembered of
        // it counts for nothing there.
        Case {
            domain: "old-enforced.test",
            taken_by: None,
            ways: [&[TlsWay::Offered], &[TlsWay::Offered]],
        },
    ];
    let site = Site::new();
    let recipients: Vec<String> = cases
        .iter()
        .map(|case| format!("user01@{}", case.domain))
        .collect();
    let from = [LOG, OLD_LOG].map(|log| (log, read(log).len()));
    for round in 0..2 {
        if round > 0 {
            site.take_back();
        }
        queue(&site, &recipients, |number| {
            text_of(round * recipients.len() + number, 20)
        });
        let mut server = site.serve();
        server.wait_ready();
        if round == 0 {
            let_it_leave(&site);
        }
        wait_for(A_HANDSHAKE_LATER, "every recipient has an answer", || {
            server.log().matches("delivery tried").count() >= recipients.len()
        });
        for (number, case) in cases.iter().enumerate() {
            let id =
                super::bounced::delivery((round * cases.len() + number + 1) as u64).to_string();
            let show = || site.administer(&["delivery", "show", &id]);
            wait_until("the record has the attempt", || {
                show().contains("  attempt 1: ")
            });
            let less = case.ways[round]
                .iter()
                .filter(|way| **way != TlsWay::Offered);
            let shown = show();
            assert_eq!(
                shown.matches("    fallback: ").count(),
                less.count(),
                "{shown}"
            );
        }
        let log = server.stop();
        for case in &cases {
            assert!(!log.contains(case.domain), "{}: {log}", case.domain);
        }
    }
    for (log, from) in from {
        let here = (0..2 * cases.len())
            .filter(|number| cases[number % cases.len()].taken_by == Some(log))
            .map(|number| (format!("<{number}@sent.example>"), 1));
        let expected: BTreeMap<String, usize> = here.collect();
        wait_until("the other server has them", || {
            taken(log, from).len() >= expected.len()
        });
        assert_eq!(taken(log, from), expected, "{log}");
    }

    let found = records(&site, 2 * recipients.len() as u64);
    for (number, (record, tried)) in found.iter().enumerate() {
        let case = &cases[number % cases.len()];
        let domain = case.domain;
        let expected = match case.taken_by {
            Some(_) => DeliveryStatus::Delivered,
            None => DeliveryStatus::Deferred,
        };
        assert_eq!(record.status, expected, "{domain}");
        let ways: Vec<TlsWay> = tried.iter().map(|detail| detail.way).collect();
        assert_eq!(ways, case.ways[number / cases.len()], "{domain}");
    }
}

/// The server trusts the keys of the root zone alone, and the harness has none of
/// them.
#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn mail_leaves_without_dane_and_one_alert_says_so_when_nothing_can_be_validated() {
    let site = Site::new();
    // No certificate matches the TLSA records of its server.
    let recipients = ["user01", "user02"].map(|user| format!("{user}@mismatched.test"));
    queue(&site, &recipients, |number| text_of(number, 20));
    let from = read(CHECKED_LOG).len();
    let mut server = site.serve();
    server.wait_ready();
    let_it_leave(&site);
    wait_until("the other server has them", || {
        taken(CHECKED_LOG, from).len() >= recipients.len()
    });
    let alerts = site.administer(&["alerts", "list"]);
    assert_eq!(alerts.matches("DANE is disabled").count(), 1, "{alerts}");
    server.stop();
    for (record, tried) in records(&site, recipients.len() as u64) {
        assert_eq!(record.status, DeliveryStatus::Delivered);
        for detail in tried {
            assert_eq!((detail.policy, detail.failure), (AppliedPolicy::None, None));
        }
    }
}

#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn an_address_another_server_calls_dead_is_refused_until_it_is_taken_off() {
    let site = Site::new();
    let desk = Desk::open(&site, "");
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let secret = submission::add_the_shop(&site);
    let_it_leave(&site);
    let dead = format!("refused@{OVER_TLS}");
    let suppression = |command: &str, more: &[&str]| {
        let line = ["sending-identity", "suppression", command, submission::SHOP];
        site.administer(&[&line[..], more].concat())
    };
    let submit = || {
        current_thread().block_on(async {
            let mut client = desk.sign_in(&secret).await.expect("signed in");
            client
                .begin(&[&dead])
                .await
                .expect("the recipient is taken");
            let stored = client.say(&submission::message("An order")).await;
            let stored = stored.expect("an answer");
            assert!(stored.starts_with("250 "), "{stored}");
        });
    };
    submit();
    wait_until("it is on the list", || {
        suppression("list", &[]).contains(&dead)
    });
    let name = dead.to_uppercase();
    current_thread().block_on(async {
        let mut client = desk.sign_in(&secret).await.expect("signed in");
        for (command, code) in [
            (format!("MAIL FROM:<{}>\r\n", submission::SENDER), "250 "),
            (format!("RCPT TO:<{name}>\r\n"), "550 5.7.1 "),
            ("DATA\r\n".to_owned(), "554 5.5.1 "),
        ] {
            let reply = client.say(&command).await.expect("an answer");
            assert!(reply.starts_with(code), "{command}: {reply}");
        }
    });
    let found = || site.administer(&["delivery", "search", "--status", "suppressed"]);
    wait_until("the refusal is recorded", || found().contains(&name));
    let found = found();
    let id = found.split("  ").next().expect("an id");
    let shown = site.administer(&["delivery", "show", id]);
    for says in [
        "message    none was taken for this recipient\n",
        &format!("sending-identity suppression remove -- shop '{name}'\n"),
        "  suppressed\n    by the Suppression list: invalid-address, ",
    ] {
        assert!(shown.contains(says), "{says}: {shown}");
    }
    suppression("remove", &[&dead]);
    submit();
    wait_until("a new bounce adds it again", || {
        suppression("list", &[]).contains(&dead)
    });
    let log = server.stop();
    super::bounced::assert_nobody_is_named(&site, &log, &[dead]);
    let found = records(&site, 3);
    let statuses = found.iter().map(|(record, _)| record.status);
    let (failed, refused) = (DeliveryStatus::BouncedSync, DeliveryStatus::Suppressed);
    assert_eq!(statuses.collect::<Vec<_>>(), [failed, refused, failed]);
    assert_eq!(found[1].0.message, None);
}

#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn a_server_that_is_killed_while_it_delivers_loses_nothing() {
    const MESSAGES: usize = 200;
    let site = Site::new();
    let recipients: Vec<String> = (0..MESSAGES)
        .map(|number| format!("user01@{}", [OVER_TLS, PLAIN][number % 2]))
        .collect();
    queue(&site, &recipients, |number| text_of(number, 500));
    let from = [LOG, PLAIN_LOG].map(|log| (log, read(log).len()));
    let all_taken = || {
        let mut all = BTreeMap::new();
        for (log, from) in from {
            all.extend(taken(log, from));
        }
        all
    };
    let mut server = site.serve();
    server.wait_ready();
    let_it_leave(&site);
    wait_until("some are delivered", || all_taken().len() >= MESSAGES / 10);
    server.signal(Signal::KILL);
    server.wait_exit();
    let before = all_taken().len();
    assert!(before < MESSAGES, "it was over before the kill");

    let mut server = site.serve();
    server.wait_ready();
    // Before any that was put off is tried again: none may be.
    let patience = OUTBOUND_RETRY_PAUSES[0] / 2;
    let deadline = now() + patience;
    while all_taken().len() != MESSAGES {
        assert!(
            now() < deadline,
            "{before} were delivered before the kill, and {} of {MESSAGES} are still missing \
             {patience:?} after the start:\n{}",
            MESSAGES - all_taken().len(),
            server.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // The last ones are committed: nothing waits.
    server.stop();
    let worst = all_taken().into_values().max();
    assert!(worst <= Some(2), "one came {worst:?} times");
    for (record, _) in records(&site, MESSAGES as u64) {
        assert_eq!(record.status, DeliveryStatus::Delivered);
    }
}
