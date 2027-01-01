//! The delivery of queued mail to the servers of others (story 5.4b), over a
//! network in memory: nothing here opens a connection.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
mod logs;
#[expect(dead_code, reason = "the tests of the policies use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use peers::{
    CONNECT, END, Gate, LIFE, MAIL_HOST, Net, Peer, Say, Stage, Tls, address, message, name,
    nobody_signs, reply, return_path, works,
};
use tabellarius_delivery::OutgoingOrigin;
use tabellarius_directory::Directory;
use tabellarius_dns::{Absence, Answer as Dns, Found};
use tabellarius_identity::{
    Identities, IdentityFamily, LimitsAsked, NewIdentity, SuppressionCause, SuppressionPeriod,
};
use tabellarius_queue::{
    Answer, AnsweredCommand, DeliveryRecord, DeliveryStatus, Downgrade, Notify, OriginalRecipient,
    Outbound, OwnCause, Protection, Returned, TlsRequirement,
};
use tabellarius_smtp::outbound::{
    ClientSession, Deadline, Failure, Opening, Outgoing, Receiver, Sources, Transaction, Transport,
    Unsigned, Verdict,
};
use tabellarius_store::{Batch, DatabaseKind, DatabaseName, OpFamily};
use tabellarius_tls::{
    CertificateCheck, ClientTls, Groups, PolicyText, versions_offered_to_mail_servers,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::host::HostSet;
use tabellarius_types::id::{AllocatedId, SendingIdentityId};
use tabellarius_types::limits::{
    OUTBOUND_ADDRESSES_PER_TRY_MAX, OUTBOUND_CLAIM_LOST_PAUSE, OUTBOUND_CONNECTIONS_PER_HOST_MAX,
    OUTBOUND_DOMAIN_PAUSE, OUTBOUND_DOMAINS_PAUSED_MAX, OUTBOUND_IDLE_CONNECTION_TIME,
    OUTBOUND_MESSAGES_PER_CONNECTION_MAX, OUTBOUND_PIECE_BYTES, OUTBOUND_RECIPIENTS_MAX,
    OUTBOUND_SERVERS_PER_TRY_MAX, OUTBOUND_SESSIONS_PER_TRY_MAX,
    OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES, OUTBOUND_TRANSACTION_TIMEOUT,
    OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX, SUPPRESSION_LIST_RETENTION, outbound_retry_pause,
};
use tabellarius_types::sending::{AllowedSender, SendingIdentityName, SendingIdentityType};
use tabellarius_types::{Clock, SystemClock};

/// Its author is at another domain than the sender of its envelope.
const TEXT: &str = "From: Shop <shop@example.com>\r\nSubject: hello\r\n\r\nhello\r\n";
/// What a server of today offers, but for TLS.
const MODERN: &[&str] = &["PIPELINING", "SIZE 50000000", "8BITMIME", "SMTPUTF8", "DSN"];

/// What a connection has to be when nobody asks for anything.
const OPPORTUNISTIC: Transport = Transport {
    allows_plaintext: true,
    certificate: CertificateCheck::Nothing,
};

/// `message` as it leaves, when it is passed on for somebody else.
async fn passed_on<'a>(stage: &Stage, message: Unsigned<'a>) -> Outgoing<'a> {
    let (signer, store) = (nobody_signs(), &stage.scratch.store);
    let origin = OutgoingOrigin::AliasForward;
    let read = signer.read(store, message.text.clone(), origin).await;
    let read = read.expect("lines");
    let finished = signer.finish(store, message, &read, 0).await;
    let (outgoing, signatures) = finished.expect("nothing is asked of a key");
    assert_eq!(signatures, None);
    outgoing
}

/// The answer that decided over the last try.
fn answer(record: &DeliveryRecord) -> Answer {
    let answers = record.events.iter().rev();
    let mut answers = answers.filter_map(|event| event.detail.answer.clone());
    answers.next().expect("a try")
}

fn own(record: &DeliveryRecord) -> OwnCause {
    match answer(record) {
        Answer::Own(cause) => cause,
        Answer::Reply(reply) => panic!("{reply:?}"),
    }
}

fn code(record: &DeliveryRecord) -> u16 {
    match answer(record) {
        Answer::Reply(reply) => reply.code,
        Answer::Own(cause) => panic!("{cause:?}"),
    }
}

/// How many times an attempt was made.
fn tries(record: &DeliveryRecord) -> Option<u32> {
    record
        .events
        .iter()
        .filter_map(|event| event.detail.number)
        .max()
}

#[tokio::test]
async fn each_recipient_has_the_answer_it_was_given_and_the_body_goes_once() {
    let each = [(&[][..], true), (MODERN, true), (MODERN, false)];
    for (offers, is_shared) in each {
        let mut stage = Stage::start("three").await;
        stage.shares_return_path.store(is_shared, Ordering::Relaxed);
        let peer = Peer::new(offers).but(|line| match line {
            line if line.contains("<later@") => reply("450 4.2.1 wait"),
            line if line.contains("<never@") => reply("550 5.1.1 nobody"),
            _ => None,
        });
        stage.net.domain("example.net", 1, peer);
        let to = ["now@example.net", "later@example.net", "never@example.net"];
        let first = stage.send(&to, TEXT).await;
        let now = stage.tried(first).await;
        assert_eq!(now.status, DeliveryStatus::Delivered);
        let Answer::Reply(reply) = answer(&now) else {
            panic!("{now:?}");
        };
        assert_eq!(reply.command, AnsweredCommand::EndOfData);
        assert_eq!(reply.remote_id.as_deref(), Some("A1b2"));
        assert_eq!(&*reply.host, "mx.example.net");
        // One commit has them all, if one transaction had.
        let (later, never) = match is_shared {
            true => (stage.record(first + 1).await, stage.record(first + 2).await),
            false => (stage.tried(first + 1).await, stage.tried(first + 2).await),
        };
        assert_eq!(
            (later.status, code(&later)),
            (DeliveryStatus::Deferred, 450)
        );
        assert_eq!(
            (never.status, code(&never)),
            (DeliveryStatus::BouncedSync, 550)
        );
        assert_eq!(later.status_at_unix_ms, now.status_at_unix_ms);
        stage.stop().await;
        let [heard] = &stage.net.heard()[..] else {
            panic!("one connection");
        };
        let received = "Received: from client.example.org\r\n\tby mail\r\n";
        assert_eq!(heard.bodies, [format!("{received}{TEXT}")]);
        assert_eq!(heard.lines[0], format!("EHLO {MAIL_HOST}"));
        assert_eq!(heard.lines.last().map(String::as_str), Some("QUIT"));
    }
}

#[tokio::test]
async fn what_the_dns_says_can_decide_alone() {
    let mut stage = Stage::start("dns").await;
    let absent = |absence| Dns::Insecure(Found::Absent(absence));
    let net = &stage.net;
    net.mx("null.example", &[(0, ".")]);
    net.mail("gone.example", absent(Absence::Name));
    net.mail("bare.example", absent(Absence::Records));
    net.mail("bogus.example", Dns::Bogus);
    let silent = Dns::Unavailable {
        reason: "timed out".to_owned(),
    };
    net.mail("silent.example", silent);
    net.mx(
        "private.example",
        &[(1, "a.private.example"), (2, "b.private.example")],
    );
    net.a(
        "a.private.example",
        &["127.0.0.1".parse().expect("an address")],
    );
    net.a(
        "b.private.example",
        &[
            "10.0.0.5",
            "0.1.2.3",
            "198.18.0.1",
            "64:ff9b::a00:5",
            "2002:a00:5::1",
        ]
        .map(|text| text.parse().expect("an address")),
    );
    net.mx("partly.example", &[(1, "mx.partly.example")]);
    net.a_partly(
        "mx.partly.example",
        &["10.0.0.5".parse().expect("an address")],
    );
    // No name of a host, and the number of an address.
    net.mx("odd.example", &[(1, "localhost"), (2, "192.0.2.9")]);
    let many: Vec<String> = (0..=OUTBOUND_SERVERS_PER_TRY_MAX)
        .map(|server| format!("mx{server}.many.example"))
        .collect();
    let many: Vec<(u16, &str)> = many.iter().map(|server| (1, &**server)).collect();
    net.mx("many.example", &many);
    net.mx("few.example", &many[1..]);
    net.mx("ours.example", &[(5, MAIL_HOST)]);
    net.a(MAIL_HOST, &[address(25)]);
    net.mx(
        "alias.example",
        &[(5, "other.example.org"), (5, "peer.example.org")],
    );
    net.a("other.example.org", &[address(26)]);
    net.a("peer.example.org", &[address(27)]);
    net.own(address(26));
    net.mx("unknown.example", &[(5, "mx.unknown.example")]);
    net.a_partly("mx.unknown.example", &[]);
    let final_ = |cause| (DeliveryStatus::BouncedSync, cause);
    let for_now = |cause| (DeliveryStatus::Deferred, cause);
    for (domain, expected) in [
        ("null.example", final_(OwnCause::NoMx)),
        ("gone.example", final_(OwnCause::DomainAbsent)),
        ("bare.example", final_(OwnCause::DomainAbsent)),
        ("bogus.example", for_now(OwnCause::NoDnsAnswer)),
        ("silent.example", for_now(OwnCause::NoDnsAnswer)),
        ("private.example", final_(OwnCause::NoAddress)),
        ("ours.example", final_(OwnCause::OnlyOurselves)),
        ("alias.example", final_(OwnCause::OnlyOurselves)),
        ("unknown.example", for_now(OwnCause::NoDnsAnswer)),
        ("partly.example", for_now(OwnCause::NoDnsAnswer)),
        ("odd.example", for_now(OwnCause::NoAddress)),
        ("many.example", for_now(OwnCause::NoAddress)),
        ("few.example", final_(OwnCause::NoAddress)),
    ] {
        let number = stage.send(&[&format!("user01@{domain}")], TEXT).await;
        let record = stage.tried(number).await;
        assert_eq!((record.status, own(&record)), expected, "{domain}");
    }
    assert_eq!(stage.net.dialed(), Vec::<IpAddr>::new());
    stage.stop().await;
}

#[tokio::test]
async fn a_domain_without_mx_is_its_own_server() {
    let mut stage = Stage::start("implicit").await;
    let absent = Dns::Secure(Found::Absent(Absence::Records));
    stage.net.mail("example.net", absent);
    stage.net.a("example.net", &[address(1)]);
    stage.net.peer(address(1), Peer::new(MODERN));
    let number = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    stage.stop().await;
}

#[tokio::test]
async fn servers_before_ourselves_are_tried_and_those_after_are_not() {
    let mut stage = Stage::start("before").await;
    let servers = [
        (1, "mx1.example.net"),
        (5, MAIL_HOST),
        (9, "mx3.example.net"),
    ];
    stage.net.mx("example.net", &servers);
    stage.net.a("mx1.example.net", &[address(1)]);
    stage.net.a(MAIL_HOST, &[address(25)]);
    stage.net.a("mx3.example.net", &[address(3)]);
    stage.net.refuse(address(1));
    stage.net.peer(address(3), Peer::new(MODERN));
    let number = stage.send(&["user01@example.net"], TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::Deferred, OwnCause::NotReached)
    );
    assert_eq!(stage.net.dialed(), [address(1)]);
    stage.stop().await;
}

#[tokio::test]
async fn a_server_that_greets_with_our_name_is_ourselves_unless_the_domain_is_hosted_now() {
    for is_hosted in [false, true] {
        let mut stage = Stage::start("greets").await;
        if is_hosted {
            stage.hosted.lock().unwrap().insert(name("example.net"));
        }
        let greeting = format!("220 {MAIL_HOST} ESMTP");
        let peer = Peer::new(MODERN).but(move |line| match line {
            CONNECT => reply(&greeting),
            _ => None,
        });
        stage.net.mx(
            "example.net",
            &[(5, "mx1.example.net"), (9, "mx2.example.net")],
        );
        stage.net.a("mx1.example.net", &[address(1)]);
        stage.net.a("mx2.example.net", &[address(2)]);
        stage.net.peer(address(1), peer);
        stage.net.peer(address(2), Peer::new(MODERN));
        let number = stage.send(&["user01@example.net"], TEXT).await;
        let record = stage.tried(number).await;
        if is_hosted {
            assert_eq!(record.status, DeliveryStatus::Delivered);
        } else {
            assert_eq!(record.status, DeliveryStatus::BouncedSync);
            assert_eq!(own(&record), OwnCause::OnlyOurselves);
        }
        assert_eq!(stage.net.dialed(), [address(1)]);
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_server_without_ehlo_gets_helo_and_that_is_noted() {
    let mut stage = Stage::start("helo").await;
    let old = Peer::new(&["STARTTLS"]).but(|line| match line {
        line if line.starts_with("EHLO") => reply("502 what?"),
        _ => None,
    });
    stage.net.domain("example.net", 1, old);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let attempts = stage.addresses(number, 1).await;
    let expected = Protection::Plaintext(Downgrade::NoExtensions);
    assert_eq!(attempts[0].detail.protection, expected);

    // It has no extension, 8BITMIME included.
    let number = stage
        .send(
            &["user01@example.net"],
            "From: shop@example.org\r\n\r\ncaf\u{e9}\r\n",
        )
        .await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::BouncedSync, OwnCause::ExtensionMissing)
    );
    stage.stop().await;
    let bodies: usize = stage
        .net
        .heard()
        .iter()
        .map(|heard| heard.bodies.len())
        .sum();
    assert_eq!(bodies, 1);
}

#[tokio::test]
async fn mail_goes_over_tls_where_it_is_offered_whatever_the_certificate() {
    let mut stage = Stage::start("tls").await;
    stage
        .net
        .domain("example.net", 1, Peer::new(MODERN).with(works()));
    let number = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let attempts = stage.addresses(number, 1).await;
    let Protection::Tls { version, group } = &attempts[0].detail.protection else {
        panic!("{attempts:?}");
    };
    assert!(versions_offered_to_mail_servers().contains(&version.as_str()));
    assert!(group.is_some());
    stage.stop().await;
    let heard = stage.net.heard();
    assert!(heard[0].is_over_tls);
    assert_eq!(heard[0].count("EHLO"), 2);
    assert_eq!(stage.counts.of("Connected(Tls"), 1);
}

#[tokio::test]
async fn a_handshake_that_fails_sends_nothing_in_plaintext_where_the_message_requires_tls() {
    let mut stage = Stage::start("old-tls").await;
    stage
        .net
        .domain("example.net", 1, Peer::new(MODERN).with(Tls::Old));
    let now = stage.clock.now_unix_ms();
    let to = ["user01@example.net"];
    let required = message(&to, TEXT.as_bytes(), TlsRequirement::Required, now);
    let number = stage.queue(required).await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::Deferred, OwnCause::TlsFailed)
    );
    let attempts = stage.addresses(number, 1).await;
    let offered = versions_offered_to_mail_servers();
    let offered = offered.into_iter().map(str::to_owned).collect();
    assert_eq!(
        attempts[0].detail.protection,
        Protection::Failed { offered }
    );
    stage.stop().await;
    assert!(
        stage
            .net
            .heard()
            .iter()
            .all(|heard| heard.count("MAIL") == 0)
    );
}

#[tokio::test]
async fn a_message_that_requires_tls_waits_for_a_server_that_has_it() {
    let mut stage = Stage::start("required").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    let now = stage.clock.now_unix_ms();
    let required = |text: &str| {
        let to = ["user01@example.net"];
        message(&to, text.as_bytes(), TlsRequirement::Required, now)
    };
    // The connection of a message that may go without is there by then.
    let number = stage.send(&["user02@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let number = stage.queue(required(TEXT)).await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::Deferred, OwnCause::TlsFailed)
    );
    stage.stop().await;
    let heard = stage.net.heard();
    assert_eq!(heard.len(), 2);
    assert_eq!((heard[0].bodies.len(), heard[1].bodies.len()), (1, 0));
}

#[tokio::test]
async fn a_server_that_turns_us_away_has_the_next_one_tried() {
    let mut stage = Stage::start("turned-away").await;
    stage.net.mx(
        "example.net",
        &[(1, "mx1.example.net"), (2, "mx2.example.net")],
    );
    stage.net.a("mx1.example.net", &[address(1)]);
    stage.net.a("mx2.example.net", &[address(2)]);
    let busy = Peer::new(MODERN).but(|line| match line {
        CONNECT => reply("554 5.7.1 go away"),
        _ => None,
    });
    stage.net.peer(address(1), busy);
    stage.net.peer(address(2), Peer::new(MODERN));
    let number = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let attempts = stage.addresses(number, 2).await;
    let seen: Vec<_> = attempts
        .iter()
        .map(|attempt| {
            let code = match &attempt.detail.answer {
                Some(Answer::Reply(reply)) => (reply.command, reply.code),
                other => panic!("{other:?}"),
            };
            let address = attempt.detail.address.expect("it was connected to");
            (attempt.tried, address, code)
        })
        .collect();
    assert_eq!(
        seen,
        [
            (1, address(1), (AnsweredCommand::Connect, 554)),
            (1, address(2), (AnsweredCommand::EndOfData, 250)),
        ]
    );
    stage.stop().await;
}

#[tokio::test]
async fn a_message_larger_than_the_server_takes_is_not_sent() {
    let mut stage = Stage::start("size").await;
    stage.net.domain("example.net", 1, Peer::new(&["SIZE 20"]));
    let number = stage.send(&["user01@example.net"], TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::BouncedSync, OwnCause::MessageTooLarge)
    );
    stage.stop().await;
    assert_eq!(stage.net.heard()[0].count("MAIL"), 0);
}

#[tokio::test]
async fn once_its_end_was_sent_no_other_server_gets_a_message() {
    for (at, is_sent) in [("DATA", false), (END, true)] {
        let mut stage = Stage::start("lost").await;
        stage.net.mx(
            "example.net",
            &[(1, "mx1.example.net"), (2, "mx2.example.net")],
        );
        stage.net.a("mx1.example.net", &[address(1)]);
        stage.net.a("mx2.example.net", &[address(2)]);
        let closes = Peer::new(MODERN).but(move |line| (line == at).then_some(Say::Close));
        stage.net.peer(address(1), closes);
        stage.net.peer(address(2), Peer::new(MODERN));
        let number = stage.send(&["user01@example.net"], TEXT).await;
        let record = stage.tried(number).await;
        if is_sent {
            assert_eq!(record.status, DeliveryStatus::Deferred);
            assert_eq!(own(&record), OwnCause::ConnectionLost);
            assert_eq!(stage.net.dialed(), [address(1)]);
        } else {
            assert_eq!(record.status, DeliveryStatus::Delivered);
        }
        stage.stop().await;
    }
}

#[tokio::test]
async fn recipients_a_server_has_no_room_for_go_in_another_transaction_at_once() {
    let mut stage = Stage::start("room").await;
    stage.shares_return_path.store(true, Ordering::Relaxed);
    let taken = Arc::new(AtomicUsize::new(0));
    let peer = Peer::new(MODERN).but(move |line| {
        if line.starts_with("MAIL") {
            taken.store(0, Ordering::Relaxed);
        }
        let is_full = line.starts_with("RCPT") && taken.fetch_add(1, Ordering::Relaxed) >= 2;
        is_full.then(|| Say::Reply("452 4.5.3 too many".to_owned()))
    });
    stage.net.domain("example.net", 1, peer);
    let to: Vec<String> = (0..5)
        .map(|user| format!("user{user}@example.net"))
        .collect();
    let to: Vec<&str> = to.iter().map(String::as_str).collect();
    let first = stage.send(&to, TEXT).await;
    for number in first..first + 5 {
        let record = stage.tried(number).await;
        assert_eq!(
            (record.status, tries(&record)),
            (DeliveryStatus::Delivered, Some(1))
        );
        assert_eq!(stage.addresses(number, 1).await.len(), 1);
    }
    stage.stop().await;
    let heard = stage.net.heard();
    assert_eq!((heard.len(), heard[0].bodies.len()), (1, 3));
}

#[tokio::test]
async fn a_message_goes_to_the_server_that_has_the_extension_it_needs() {
    let eight_bit = "From: shop@example.org\r\n\r\ncaf\u{e9}\r\n";
    let utf8 = "From: shop@example.org\r\nSubject: caf\u{e9}\r\n\r\nhello\r\n";
    for (text, to, lacks, has, cause) in [
        (
            eight_bit,
            "user01@example.net",
            "SIZE 9999",
            "8BITMIME",
            OwnCause::ExtensionMissing,
        ),
        (
            utf8,
            "user01@example.net",
            "8BITMIME",
            "SMTPUTF8",
            OwnCause::Utf8Missing,
        ),
        (
            TEXT,
            "us\u{e9}r@example.net",
            "8BITMIME",
            "SMTPUTF8",
            OwnCause::Utf8Missing,
        ),
    ] {
        for is_found in [true, false] {
            let mut stage = Stage::start("extension").await;
            stage.net.mx(
                "example.net",
                &[(1, "mx1.example.net"), (2, "mx2.example.net")],
            );
            stage.net.a("mx1.example.net", &[address(1)]);
            stage.net.a("mx2.example.net", &[address(2)]);
            stage.net.peer(address(1), Peer::new(&[lacks]));
            let second = [if is_found { has } else { lacks }, "8BITMIME"];
            let second = if cause == OwnCause::ExtensionMissing {
                &second[..1]
            } else {
                &second
            };
            stage.net.peer(address(2), Peer::new(second));
            let number = stage.send(&[to], text).await;
            let record = stage.tried(number).await;
            if is_found {
                assert_eq!(record.status, DeliveryStatus::Delivered, "{text} {to}");
            } else {
                assert_eq!(record.status, DeliveryStatus::BouncedSync, "{text} {to}");
                assert_eq!(own(&record), cause);
            }
            stage.stop().await;
            assert!(stage.net.heard()[0].count("MAIL") == 0);
        }
    }
}

#[tokio::test]
async fn a_server_with_dsn_is_asked_to_report_failures_whatever_the_submitter_asked() {
    let mut stage = Stage::start("dsn").await;
    stage
        .net
        .domain("xn--bcher-kva.example", 1, Peer::new(MODERN));
    let now = stage.clock.now_unix_ms();
    let to = [
        "user01@b\u{fc}cher.example",
        "us\u{e9}r@b\u{fc}cher.example",
    ];
    let mut sent = message(&to, TEXT.as_bytes(), TlsRequirement::Opportunistic, now);
    sent.envelope.returned = Some(Returned::Full);
    sent.envelope.id = Some("a+b".to_owned());
    sent.recipients[0].recipient.notify = Some(Notify {
        success: false,
        failure: false,
        delay: false,
    });
    sent.recipients[0].recipient.original = Some(OriginalRecipient {
        kind: "rfc822".to_owned(),
        address: "list@example.org".to_owned(),
    });
    let first = stage.queue(sent).await;
    for number in [first, first + 1] {
        assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    }
    stage.stop().await;
    let heard = stage.net.heard();
    let size = heard[0].bodies[0].len();
    let from = |number| {
        let path = return_path(number, "example.com");
        format!("MAIL FROM:<{path}> SIZE={size}")
    };
    let asked = "RET=HDRS ENVID=a+2Bb";
    let domain = "xn--bcher-kva.example";
    assert_eq!(
        heard[0].lines[1..7],
        [
            format!("{} {asked}", from(first)),
            format!("RCPT TO:<user01@{domain}> NOTIFY=FAILURE ORCPT=rfc822;user01@{domain}"),
            "DATA".to_owned(),
            format!("{} SMTPUTF8 {asked}", from(first + 1)),
            format!(
                "RCPT TO:<us\u{e9}r@{domain}> NOTIFY=FAILURE ORCPT=utf-8;us\\x{{E9}}r@{domain}"
            ),
            "DATA".to_owned(),
        ]
    );
}

#[tokio::test]
async fn each_recipient_has_a_return_path_and_its_result_before_the_next_one_goes() {
    let mut stage = Stage::start("return-paths").await;
    let (ends, goes_on) = (AtomicUsize::new(0), Arc::new(AtomicBool::new(false)));
    let gate = is_set(&goes_on);
    let peer = Peer::new(MODERN).but(move |line| {
        let is_second = line == END && ends.fetch_add(1, Ordering::Relaxed) == 1;
        is_second.then(|| Say::Once(gate.clone(), "250 ok".to_owned()))
    });
    stage.net.domain("example.net", 1, peer);
    let to = ["a@example.net", "b@example.net", "c@example.net"];
    let first = stage.send(&to, TEXT).await;
    assert_eq!(stage.tried(first).await.status, DeliveryStatus::Delivered);
    while stage.net.heard()[0].bodies.len() < 2 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    for number in [first + 1, first + 2] {
        assert_eq!(stage.record(number).await.status, DeliveryStatus::Queued);
    }
    goes_on.store(true, Ordering::Relaxed);
    for number in first..first + 3 {
        assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
        // One server, whatever it took.
        assert_eq!(stage.addresses(number, 1).await.len(), 1);
    }
    stage.stop().await;
    let [heard] = &stage.net.heard()[..] else {
        panic!("one connection");
    };
    let of = |verb| {
        heard
            .lines
            .iter()
            .filter(move |line| line.starts_with(verb))
    };
    for ((number, address), (mail, rcpt)) in (first..).zip(to).zip(of("MAIL").zip(of("RCPT"))) {
        let path = return_path(number, "example.com");
        assert!(mail.starts_with(&format!("MAIL FROM:<{path}>")), "{mail}");
        assert!(rcpt.starts_with(&format!("RCPT TO:<{address}>")), "{rcpt}");
    }
    assert_eq!((heard.count("MAIL"), heard.bodies.len()), (3, 3));
}

#[tokio::test]
async fn those_a_server_had_no_turn_for_come_back_at_once_without_a_try() {
    for (how, most, has_another) in [
        (Say::Reply("421 4.7.0 enough".to_owned()), 2, false),
        (Say::Close, 2, false),
        (Say::Close, 1, false),
        (Say::Reply("421 4.7.0 enough".to_owned()), 2, true),
        (Say::Close, 1, true),
    ] {
        let mut stage = Stage::start("turns").await;
        let (taken, ends) = (AtomicUsize::new(0), how.clone());
        let peer = Peer::new(MODERN).but(move |line| {
            if line == CONNECT {
                taken.store(0, Ordering::Relaxed);
            }
            let is_over = line.starts_with("MAIL") && taken.fetch_add(1, Ordering::Relaxed) >= most;
            is_over.then(|| ends.clone())
        });
        let mut peers = vec![peer];
        peers.extend(has_another.then(refuses_all));
        servers(&stage.net, "example.net", peers);
        let to: Vec<String> = (0..5).map(|user| format!("u{user}@example.net")).collect();
        let to: Vec<&str> = to.iter().map(String::as_str).collect();
        let first = stage.send(&to, TEXT).await;
        for number in first..first + 5 {
            let record = stage.tried(number).await;
            let found = (record.status, tries(&record));
            assert_eq!(found, (DeliveryStatus::Delivered, Some(1)), "{how:?}");
        }
        stage.stop().await;
        let dialed = stage.net.dialed();
        assert!(dialed.iter().all(|to| *to == address(1)), "{dialed:?}");
        let heard = stage.net.heard();
        let bodies: Vec<_> = heard.iter().map(|one| one.bodies.len()).collect();
        let all_but_last = &bodies[..bodies.len() - 1];
        assert!(
            all_but_last.iter().all(|count| *count == most),
            "{bodies:?}"
        );
        assert_eq!(bodies.iter().sum::<usize>(), 5);
    }
}

/// A server that would end every recipient for good.
fn refuses_all() -> Peer {
    Peer::new(MODERN).but(|line| {
        line.starts_with("RCPT")
            .then(|| reply("550 5.1.1 no"))
            .flatten()
    })
}

/// The one that ends the connection here is this server.
#[tokio::test]
async fn those_a_used_connection_has_no_room_for_go_to_the_same_server_again() {
    let mut stage = Stage::start("no-room").await;
    let peers = vec![Peer::new(MODERN), refuses_all()];
    servers(&stage.net, "example.net", peers);
    for _ in 1..OUTBOUND_MESSAGES_PER_CONNECTION_MAX {
        let number = stage.send(&["a@example.net"], TEXT).await;
        stage.addresses(number, 1).await;
    }
    let to = ["a@example.net", "b@example.net", "c@example.net"];
    let first = stage.send(&to, TEXT).await;
    for number in first..first + 3 {
        let record = stage.tried(number).await;
        let found = (record.status, tries(&record));
        assert_eq!(found, (DeliveryStatus::Delivered, Some(1)));
    }
    stage.stop().await;
    assert_eq!(stage.net.dialed(), [address(1); 2]);
    let heard = stage.net.heard();
    let bodies: Vec<_> = heard.iter().map(|one| one.bodies.len()).collect();
    assert_eq!(bodies, [OUTBOUND_MESSAGES_PER_CONNECTION_MAX, 2]);
}

/// It was offered to each server there is, so it waits as any other, though
/// another recipient has its result.
#[tokio::test]
async fn one_that_was_put_off_waits_when_the_connection_to_the_next_server_is_gone() {
    let mut stage = Stage::start("gone-next").await;
    let puts_off = Peer::new(MODERN).but(|line| {
        line.starts_with("RCPT TO:<b@")
            .then(|| reply("450 4.2.0 later"))
            .flatten()
    });
    let mails = AtomicUsize::new(0);
    let ends = Peer::new(MODERN).but(move |line| {
        let is_second = line.starts_with("MAIL") && mails.fetch_add(1, Ordering::Relaxed) > 0;
        is_second.then_some(Say::Close)
    });
    servers(&stage.net, "example.net", vec![puts_off, ends]);
    stage.net.mx("other.example", &[(1, "mx2.example.net")]);
    let number = stage.send(&["a@other.example"], TEXT).await;
    stage.addresses(number, 1).await;
    stage.net.refuse(address(2));

    let first = stage.send(&["a@example.net", "b@example.net"], TEXT).await;
    assert_eq!(stage.tried(first).await.status, DeliveryStatus::Delivered);
    let record = stage.tried(first + 1).await;
    let found = (record.status, tries(&record));
    assert_eq!(found, (DeliveryStatus::Deferred, Some(1)));
    stage.stop().await;
    let heard = stage.net.heard();
    let asked = heard.iter().flat_map(|one| &one.lines);
    let asked = asked.filter(|line| line.starts_with("RCPT TO:<b@"));
    assert_eq!(asked.count(), 1);
}

#[tokio::test]
async fn a_server_that_ends_the_connection_before_it_decides_puts_all_off() {
    for at in ["MAIL", "RCPT", "DATA", END] {
        let mut stage = Stage::start("all-off").await;
        let closes = Peer::new(MODERN).but(move |line| line.starts_with(at).then_some(Say::Close));
        stage.net.domain("example.net", 1, closes);
        let first = stage.send(&["a@example.net", "b@example.net"], TEXT).await;
        // The second one was never named to it.
        for (number, cause) in [
            (first, OwnCause::ConnectionLost),
            (first + 1, OwnCause::NoTurn),
        ] {
            let record = stage.tried(number).await;
            assert_eq!(
                (record.status, own(&record), tries(&record)),
                (DeliveryStatus::Deferred, cause, Some(1)),
                "{at}"
            );
        }
        assert_eq!(stage.net.dialed().len(), 1, "{at}");
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_message_without_an_author_waits_and_nobody_is_connected_to() {
    let mut stage = Stage::start("author").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    let number = stage.send(&["a@example.net"], "Subject: a\r\n\r\n").await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::Deferred, OwnCause::Internal)
    );
    assert!(stage.net.dialed().is_empty());
    stage.stop().await;
}

/// Its bounces would come back to nowhere.
#[tokio::test]
async fn a_message_waits_without_a_try_while_no_key_signs_its_return_path() {
    let mut stage = Stage::open("no-key").await;
    stage.has_key.store(false, Ordering::Relaxed);
    stage.deliver(Duration::from_secs(60));
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    let (lines, _guards) = logs::Lines::capture();
    let number = stage.send(&["a@example.net"], TEXT).await;
    while !lines.take().contains("no key for its return paths") {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let record = stage.record(number).await;
    assert_eq!(
        (record.status, tries(&record)),
        (DeliveryStatus::Queued, None)
    );
    assert!(stage.net.dialed().is_empty());

    stage.has_key.store(true, Ordering::Relaxed);
    stage.elapse(OUTBOUND_CLAIM_LOST_PAUSE);
    let record = stage.tried(number).await;
    let found = (record.status, tries(&record));
    assert_eq!(found, (DeliveryStatus::Delivered, Some(1)));
    stage.stop().await;
}

#[tokio::test]
async fn a_message_that_waits_in_a_file_arrives_whole() {
    let mut stage = Stage::start("long").await;
    stage
        .net
        .domain("example.net", 1, Peer::new(MODERN).with(works()));
    let line = "..0123456789 this line begins with dots\r\n";
    let lines = line.repeat(8 * OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES / line.len());
    let text = format!("{TEXT}{lines}");
    let number = stage.send(&["user01@example.net"], &text).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    stage.stop().await;
    let heard = stage.net.heard();
    // The peer leaves the dots that were added.
    let body = heard[0].bodies[0].replace("\r\n...", "\r\n..");
    assert!(body.ends_with(&text));
    stage.scratch.assert_spool_is_empty();
}

#[tokio::test]
async fn a_connection_is_used_again_for_a_while_and_a_number_of_messages() {
    let mut stage = Stage::start("reuse").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    for _ in 0..=OUTBOUND_MESSAGES_PER_CONNECTION_MAX {
        let number = stage.send(&["user01@example.net"], TEXT).await;
        stage.addresses(number, 1).await;
    }
    let counts = |stage: &Stage| {
        let heard = stage.net.heard();
        heard.iter().map(|one| one.bodies.len()).collect::<Vec<_>>()
    };
    assert_eq!(counts(&stage), [OUTBOUND_MESSAGES_PER_CONNECTION_MAX, 1]);

    stage.elapse(OUTBOUND_IDLE_CONNECTION_TIME);
    while stage.net.heard()[1].count("QUIT") == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let number = stage.send(&["user01@example.net"], TEXT).await;
    stage.tried(number).await;
    assert_eq!(counts(&stage), [OUTBOUND_MESSAGES_PER_CONNECTION_MAX, 1, 1]);
    stage.stop().await;
}

#[tokio::test]
async fn a_connection_that_ended_while_it_waited_costs_no_try() {
    for how in [
        Say::Close,
        Say::Reply("421 4.4.2 idle for too long".to_owned()),
    ] {
        let mut stage = Stage::start("stale").await;
        let mails = Arc::new(AtomicUsize::new(0));
        let peer = Peer::new(MODERN).but(move |line| {
            let is_second = line.starts_with("MAIL") && mails.fetch_add(1, Ordering::Relaxed) == 1;
            is_second.then(|| how.clone())
        });
        stage.net.domain("example.net", 1, peer);
        for _ in 0..2 {
            let number = stage.send(&["user01@example.net"], TEXT).await;
            let record = stage.tried(number).await;
            assert_eq!(
                (record.status, tries(&record)),
                (DeliveryStatus::Delivered, Some(1))
            );
            assert_eq!(stage.addresses(number, 1).await.len(), 1);
        }
        assert_eq!(stage.net.heard().len(), 2);
        stage.stop().await;
    }
}

#[tokio::test]
async fn much_mail_for_a_domain_that_never_answers_holds_no_other_up() {
    const ENTRIES: usize = 1_000;
    let mut stage = Stage::open("fair").await;
    stage.net.mx("dead.example", &[(1, "mx.dead.example")]);
    stage.net.a("mx.dead.example", &[address(9)]);
    stage.net.dead(address(9));
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    for _ in 0..ENTRIES {
        stage.send(&["user01@dead.example"], TEXT).await;
    }
    stage.deliver(Duration::ZERO);
    while stage.net.dialed().len() < OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let begun = SystemClock.monotonic();
    let number = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let took = SystemClock.monotonic() - begun;
    assert!(took < Duration::from_secs(5), "{took:?}");
    let dead = stage
        .net
        .dialed()
        .into_iter()
        .filter(|to| *to == address(9));
    assert_eq!(dead.count(), OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX);
    stage.stop().await;
}

#[tokio::test]
async fn a_domain_that_was_not_reached_is_left_alone_for_a_while() {
    let mut stage = Stage::start("pause").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    stage.net.refuse(address(1));
    let first = stage.send(&["user01@example.net"], TEXT).await;
    let record = stage.tried(first).await;
    assert_eq!(own(&record), OwnCause::NotReached);
    // Its journal is written before the domain is told to wait.
    stage.addresses(first, 1).await;
    stage.net.domain("example.com", 2, Peer::new(MODERN));
    let other = stage.send(&["user01@example.com"], TEXT).await;
    stage.addresses(other, 1).await;
    let second = stage.send(&["user02@example.net"], TEXT).await;
    let other = stage.send(&["user02@example.com"], TEXT).await;
    stage.addresses(other, 1).await;
    assert_eq!(stage.record(second).await.status, DeliveryStatus::Queued);

    stage.net.domain("example.net", 1, Peer::new(MODERN));
    stage.elapse(OUTBOUND_DOMAIN_PAUSE);
    assert_eq!(stage.tried(second).await.status, DeliveryStatus::Delivered);
    stage.stop().await;
}

#[tokio::test]
async fn mail_for_a_server_with_all_its_connections_waits_without_a_try() {
    let mut stage = Stage::start("full").await;
    let is_held = Arc::new(Mutex::new(true));
    let held = Arc::clone(&is_held);
    // All these domains have one server, which holds every message back.
    let peer = Peer::new(MODERN).but(move |line| {
        let holds = line == END && *held.lock().unwrap();
        holds.then_some(Say::Silence)
    });
    stage.net.a("mx.example.net", &[address(1)]);
    stage.net.peer(address(1), peer);
    let domains = OUTBOUND_CONNECTIONS_PER_HOST_MAX + 3;
    let mut numbers = Vec::new();
    for domain in 0..domains {
        let domain = format!("d{domain}.example");
        stage.net.mx(&domain, &[(1, "mx.example.net")]);
        numbers.push(stage.send(&[&format!("user01@{domain}")], TEXT).await);
    }
    let ended = || {
        let heard = stage.net.heard();
        heard
            .iter()
            .filter(|heard| !heard.bodies.is_empty())
            .count()
    };
    while ended() < OUTBOUND_CONNECTIONS_PER_HOST_MAX {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Another domain is served meanwhile, so the worker came by the others.
    stage.net.domain("example.com", 2, Peer::new(MODERN));
    let other = stage.send(&["user01@example.com"], TEXT).await;
    assert_eq!(stage.tried(other).await.status, DeliveryStatus::Delivered);
    assert_eq!(
        stage.net.heard().len(),
        OUTBOUND_CONNECTIONS_PER_HOST_MAX + 1
    );
    for &number in &numbers {
        assert_eq!(tries(&stage.record(number).await), None);
    }

    // What holds them back ends with the worker, and another one finds room.
    *is_held.lock().unwrap() = false;
    stage.stop_now().await;
    stage.deliver(Duration::from_secs(60));
    stage.elapse(Duration::from_secs(60));
    for number in numbers {
        let record = stage.tried(number).await;
        assert_eq!(
            (record.status, tries(&record)),
            (DeliveryStatus::Delivered, Some(1))
        );
    }
    stage.stop().await;
}

#[tokio::test]
async fn a_domain_that_waits_for_a_server_has_its_turn_once_a_connection_ends() {
    let mut stage = Stage::start("turn").await;
    let peer = Peer::new(MODERN).but(|line| (line == END).then_some(Say::Close));
    stage.net.a("mx.example.net", &[address(1)]);
    stage.net.peer(address(1), peer);
    let mut numbers = Vec::new();
    for domain in 0..4 * OUTBOUND_CONNECTIONS_PER_HOST_MAX {
        let domain = format!("d{domain}.example");
        stage.net.mx(&domain, &[(1, "mx.example.net")]);
        numbers.push(stage.send(&[&format!("user01@{domain}")], TEXT).await);
    }
    for number in numbers {
        let record = stage.tried(number).await;
        assert_eq!(
            (record.status, tries(&record)),
            (DeliveryStatus::Deferred, Some(1))
        );
    }
    stage.stop().await;
}

#[tokio::test]
async fn a_panic_ends_its_attempt_alone() {
    let mut stage = Stage::start("panic").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    stage.net.panic(true);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::Deferred, OwnCause::Internal)
    );
    assert_eq!(stage.counts.of("Panicked"), 1);
    stage.net.panic(false);
    let number = stage.send(&["user02@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    stage.stop().await;
}

/// Gives `domain` the servers `mx1` and so on of `example.net`, in this order of
/// preference.
fn servers(net: &Net, domain: &str, peers: Vec<Peer>) {
    let names: Vec<String> = (1..=peers.len())
        .map(|number| format!("mx{number}.example.net"))
        .collect();
    let servers: Vec<(u16, &str)> = (1..).zip(names.iter().map(String::as_str)).collect();
    net.mx(domain, &servers);
    for ((host, name), peer) in (1..).zip(&names).zip(peers) {
        net.a(name, &[address(host)]);
        net.peer(address(host), peer);
    }
}

fn is_set(flag: &Arc<AtomicBool>) -> Gate {
    let flag = Arc::clone(flag);
    Gate::new(move || flag.load(Ordering::Relaxed))
}

#[tokio::test]
async fn a_refusal_of_the_sender_holds_when_the_connection_ends_after_it() {
    for how in [Say::Close, Say::Reply("421 4.3.2 closing".to_owned())] {
        for is_reused in [false, true] {
            let mut stage = Stage::start("refused-sender").await;
            let refuses = Arc::new(AtomicBool::new(!is_reused));
            let (rule, how) = (Arc::clone(&refuses), how.clone());
            let peer = Peer::new(MODERN).but(move |line| match line {
                _ if !rule.load(Ordering::Relaxed) => None,
                line if line.starts_with("MAIL") => reply("554 5.7.1 never you"),
                line if line.starts_with("RCPT") => Some(how.clone()),
                _ => None,
            });
            stage.net.domain("example.net", 1, peer);
            if is_reused {
                let number = stage.send(&["user01@example.net"], TEXT).await;
                stage.addresses(number, 1).await;
                refuses.store(true, Ordering::Relaxed);
            }
            let number = stage.send(&["user01@example.net"], TEXT).await;
            let record = stage.tried(number).await;
            assert_eq!(
                (record.status, code(&record)),
                (DeliveryStatus::BouncedSync, 554)
            );
            assert_eq!(stage.net.heard().len(), 1);
            stage.stop().await;
        }
    }
}

#[tokio::test]
async fn a_recipient_put_off_alone_goes_to_the_next_server() {
    let mut stage = Stage::start("put-off").await;
    let first = Peer::new(MODERN).but(|line| match line {
        line if line.contains("<later@") => reply("451 4.7.1 wait"),
        _ => None,
    });
    servers(&stage.net, "example.net", vec![first, Peer::new(MODERN)]);
    let first = stage
        .send(&["now@example.net", "later@example.net"], TEXT)
        .await;
    for number in [first, first + 1] {
        let record = stage.tried(number).await;
        // One that is put off is tried again long after.
        assert_eq!(
            (record.status, tries(&record)),
            (DeliveryStatus::Delivered, Some(1))
        );
    }
    stage.stop().await;
    let heard = stage.net.heard();
    let named = heard.iter().map(|one| (one.address, one.count("RCPT")));
    assert_eq!(
        named.collect::<Vec<_>>(),
        [(Some(address(1)), 2), (Some(address(2)), 1)]
    );
}

#[tokio::test]
async fn many_domains_that_wait_for_one_server_hold_no_other_up() {
    let mut stage = Stage::open("crowded").await;
    let holds = Peer::new(MODERN).but(|line| (line == END).then_some(Say::Silence));
    stage.net.a("mx.example.net", &[address(1)]);
    stage.net.peer(address(1), holds);
    let domains = OUTBOUND_DOMAINS_PAUSED_MAX + OUTBOUND_CONNECTIONS_PER_HOST_MAX + 3;
    let mut last = 0;
    for domain in 0..domains {
        let domain = format!("d{domain}.example");
        stage.net.mx(&domain, &[(1, "mx.example.net")]);
        last = stage.send(&[&format!("user01@{domain}")], TEXT).await;
    }
    stage.net.domain("example.com", 2, Peer::new(MODERN));
    let other = stage.send(&["user01@example.com"], TEXT).await;
    stage.deliver(Duration::ZERO);
    assert_eq!(stage.tried(other).await.status, DeliveryStatus::Delivered);
    assert_eq!(tries(&stage.record(last).await), None);
    stage.stop().await;
}

#[tokio::test]
async fn a_server_after_one_whose_tls_failed_is_had_as_any_other() {
    let mut stage = Stage::start("next-in-plaintext").await;
    let wants_tls = Peer::new(MODERN).with(Tls::Old).but(|line| match line {
        line if line.starts_with("MAIL") => reply("530 5.7.0 STARTTLS first"),
        _ => None,
    });
    servers(
        &stage.net,
        "example.net",
        vec![wants_tls, Peer::new(MODERN)],
    );
    let number = stage.send(&["user01@example.net"], TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    stage.stop().await;
    let bodies = stage.net.heard();
    let bodies: Vec<_> = bodies.iter().map(|heard| heard.bodies.len()).collect();
    assert_eq!(bodies, [0, 0, 1], "twice to the first one");
}

#[tokio::test]
async fn our_name_in_a_greeting_ends_no_message_that_requires_tls() {
    for at in [CONNECT, "EHLO"] {
        let mut stage = Stage::start("forged").await;
        let forged = Peer::new(MODERN).but(move |line| match line {
            line if line.starts_with(at) && at == CONNECT => {
                reply(&format!("220 {MAIL_HOST} ESMTP"))
            }
            line if line.starts_with(at) => reply(&format!("250 {MAIL_HOST}")),
            _ => None,
        });
        stage.net.domain("example.net", 1, forged);
        let now = stage.clock.now_unix_ms();
        let to = ["user01@example.net"];
        let required = message(&to, TEXT.as_bytes(), TlsRequirement::Required, now);
        let number = stage.queue(required).await;
        let record = stage.tried(number).await;
        assert_eq!(
            (record.status, own(&record)),
            (DeliveryStatus::Deferred, OwnCause::OnlyOurselves)
        );
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_message_with_half_an_end_of_line_is_refused_before_it_leaves() {
    let mut stage = Stage::start("line-ends").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    for text in ["a\r\n\n.\nMAIL FROM:<>\r\n", "a\rb\r\n"] {
        let number = stage.send(&["user01@example.net"], text).await;
        let record = stage.tried(number).await;
        assert_eq!(
            (record.status, own(&record)),
            (DeliveryStatus::BouncedSync, OwnCause::LineEnds)
        );
    }
    assert!(stage.net.dialed().is_empty());
    stage.stop().await;
}

#[tokio::test]
async fn a_server_with_an_underscore_in_its_name_has_its_mail() {
    let mut stage = Stage::start("underscore").await;
    stage.net.mx("example.net", &[(1, "mx_1.example.net")]);
    stage.net.a("mx_1.example.net", &[address(1)]);
    stage.net.peer(address(1), Peer::new(MODERN).with(works()));
    let number = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    assert!(stage.net.heard()[0].is_over_tls);
    stage.stop().await;
}

#[tokio::test]
async fn an_extension_is_missing_for_good_only_once_every_server_was_asked() {
    let eight_bit = "From: shop@example.org\r\n\r\ncaf\u{e9}\r\n";
    let v6: IpAddr = "2001:db8::1".parse().expect("an address");
    for (count, is_last_asked, status) in [
        (
            OUTBOUND_SESSIONS_PER_TRY_MAX,
            true,
            DeliveryStatus::BouncedSync,
        ),
        (
            OUTBOUND_SESSIONS_PER_TRY_MAX + 1,
            true,
            DeliveryStatus::Deferred,
        ),
        (
            OUTBOUND_SESSIONS_PER_TRY_MAX,
            false,
            DeliveryStatus::Deferred,
        ),
    ] {
        let mut stage = Stage::start("asked").await;
        servers(&stage.net, "example.net", vec![Peer::new(&[]); count]);
        if !is_last_asked {
            // No mail leaves over IPv6 here.
            stage.net.a(&format!("mx{count}.example.net"), &[v6]);
        }
        let number = stage.send(&["user01@example.net"], eight_bit).await;
        let record = stage.tried(number).await;
        assert_eq!(
            (record.status, own(&record)),
            (status, OwnCause::ExtensionMissing)
        );
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_session_over_a_connection_that_was_there_counts_as_any_other() {
    let mut stage = Stage::start("sessions").await;
    let busy = Arc::new(AtomicBool::new(false));
    let count = OUTBOUND_SESSIONS_PER_TRY_MAX + 1;
    let peers = (0..count).map(|_| {
        let busy = Arc::clone(&busy);
        Peer::new(MODERN).but(move |line| {
            let is_put_off = line.starts_with("MAIL") && busy.load(Ordering::Relaxed);
            is_put_off.then(|| Say::Reply("451 4.3.0 later".to_owned()))
        })
    });
    servers(&stage.net, "example.net", peers.collect());
    for server in 1..=count {
        let domain = format!("d{server}.example");
        stage
            .net
            .mx(&domain, &[(1, &format!("mx{server}.example.net"))]);
        let number = stage.send(&[&format!("user01@{domain}")], TEXT).await;
        stage.addresses(number, 1).await;
    }
    busy.store(true, Ordering::Relaxed);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Deferred);
    stage.stop().await;
    let heard = stage.net.heard();
    assert_eq!(heard.len(), count, "each connection was used again");
    let asked: usize = heard.iter().map(|heard| heard.count("MAIL")).sum();
    assert_eq!(asked, count + OUTBOUND_SESSIONS_PER_TRY_MAX);
}

#[tokio::test]
async fn an_attempt_that_went_nowhere_ends_no_pause() {
    let mut stage = Stage::open("nowhere").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    stage.net.refuse(address(1));
    stage.net.domain("example.com", 2, Peer::new(MODERN));
    stage.net.answers("example.net", 1);
    let first = stage.send(&["user01@example.net"], TEXT).await;
    let second = stage.send(&["user02@example.net"], TEXT).await;
    // Both are claimed before either ends.
    stage.deliver(Duration::from_secs(60));
    // Another domain has its turn only once the worker came by the two.
    let round = async |stage: &Stage| {
        for _ in 0..2 {
            let other = stage.send(&["user01@example.com"], TEXT).await;
            stage.addresses(other, 1).await;
        }
    };
    round(&stage).await;
    assert!(stage.net.is_silent("example.net"));
    let (one, other) = (stage.record(first).await, stage.record(second).await);
    let waits = match (one.status, other.status) {
        (DeliveryStatus::Deferred, DeliveryStatus::Queued) => second,
        (DeliveryStatus::Queued, DeliveryStatus::Deferred) => first,
        both => panic!("{both:?}"),
    };
    let gone = Dns::Insecure(Found::Absent(Absence::Name));
    stage.net.mail("example.net", gone);
    stage.net.answers("example.net", usize::MAX);
    let record = stage.tried(waits).await;
    assert_eq!(own(&record), OwnCause::DomainAbsent);
    round(&stage).await;

    stage.net.domain("example.net", 1, Peer::new(MODERN));
    let third = stage.send(&["user03@example.net"], TEXT).await;
    round(&stage).await;
    assert_eq!(stage.record(third).await.status, DeliveryStatus::Queued);
    stage.elapse(OUTBOUND_DOMAIN_PAUSE);
    assert_eq!(stage.tried(third).await.status, DeliveryStatus::Delivered);
    stage.stop().await;
}

#[tokio::test]
async fn a_recipient_whose_time_is_over_is_counted_and_logged_as_expired() {
    let (lines, _guards) = logs::Lines::capture();
    let mut stage = Stage::start("expired").await;
    let answers = Arc::new(AtomicBool::new(false));
    let gate = is_set(&answers);
    let peer = Peer::new(MODERN).but(move |line| {
        let late = Say::Once(gate.clone(), "451 4.7.1 wait".to_owned());
        line.starts_with("RCPT").then_some(late)
    });
    stage.net.domain("example.net", 1, peer);
    let short = |stage: &Stage| {
        let now = stage.clock.now_unix_ms();
        let to = ["user01@example.net"];
        let mut sent = message(&to, TEXT.as_bytes(), TlsRequirement::Opportunistic, now);
        sent.expires_at_unix_ms = now + 500;
        sent
    };
    let number = stage.queue(short(&stage)).await;
    while stage
        .net
        .heard()
        .iter()
        .all(|heard| heard.count("RCPT") == 0)
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // By the clock of the store too, which says what has aged.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let store = Arc::clone(&stage.scratch.store);
    store.maintain(&NoAlerts).await.expect("open");
    stage.clock.elapse(Duration::from_secs(1));
    answers.store(true, Ordering::Relaxed);
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Expired);
    stage.stop().await;
    assert_eq!(stage.counts.expired(), 1);
    assert_eq!(lines.take().matches("outcome=\"expired\"").count(), 1);

    // One that nobody tries.
    let number = stage.queue(short(&stage)).await;
    let past = stage.clock.now_unix_ms() + 500;
    let ended = stage.outbound.expire(&store, past).await;
    assert_eq!(ended.expect("committed"), 1);
    assert_eq!(stage.record(number).await.status, DeliveryStatus::Expired);
    assert_eq!(lines.take().matches("outcome=\"expired\"").count(), 1);
}

/// A stage whose queue has the Suppression lists of a server with one identity,
/// that of the messages.
async fn stage_of_the_shop(test: &str) -> Stage {
    let mut stage = Stage::open(test).await;
    let (store, now) = (&stage.scratch.store, stage.clock.now_unix_ms());
    let system = || Actor::new(Principal::System);
    let server = HostSet::new(name(MAIL_HOST)).expect("short");
    let directory = Directory::load(server, Vec::new(), store).await;
    let directory = directory.expect("loaded");
    let hosted = directory.create_domain(store, system(), now, name("example.com"), None);
    hosted.await.expect("added");
    directory.finish().await;
    let identities = Arc::new(Identities::load(store).await.expect("loaded"));
    let sender = AllowedSender::parse_typed("shop@example.com").expect("a sender");
    let new = NewIdentity {
        name: SendingIdentityName::parse_typed("shop").expect("a name"),
        kind: SendingIdentityType::Transactional,
        senders: [sender].into(),
        sources: [].into(),
        limits: LimitsAsked::default(),
    };
    let created = identities.create(store, system(), now, new).await;
    created.expect("created");
    let lasts = Box::new(|| SUPPRESSION_LIST_RETENTION);
    let outbound = Outbound::new(Arc::clone(&stage.clock) as _);
    stage.outbound = Arc::new(outbound.with_suppressions(identities, lasts));
    stage.deliver(Duration::from_secs(60));
    stage
}

#[tokio::test]
async fn who_was_refused_for_good_gets_no_connection_after_that() {
    let (lines, _guards) = logs::Lines::capture();
    let mut stage = stage_of_the_shop("suppressed").await;
    let peer = Peer::new(MODERN).but(|line| {
        let is_gone = line.contains("<gone@");
        is_gone.then(|| reply("550 5.1.1 nobody")).flatten()
    });
    stage.net.domain("example.net", 1, peer);
    let first = stage.send(&["gone@example.net"], TEXT).await;
    let failed = stage.tried(first).await;
    assert_eq!(failed.status, DeliveryStatus::BouncedSync);

    let both = stage
        .send(&["Gone@example.net", "a@example.net"], TEXT)
        .await;
    assert_eq!(stage.tried(both).await.status, DeliveryStatus::Suppressed);
    assert_eq!(
        stage.tried(both + 1).await.status,
        DeliveryStatus::Delivered
    );
    let alone = stage.send(&["gone@example.net"], TEXT).await;
    let ended = stage.tried(alone).await;
    assert_eq!(ended.status, DeliveryStatus::Suppressed);
    assert_eq!(tries(&ended), None, "no attempt was made");
    let by = ended
        .events
        .last()
        .and_then(|event| event.detail.suppressed_by);
    assert_eq!(by.expect("the reason").failure, failed.id);
    stage.stop().await;
    let named = stage.net.heard();
    let named = named.iter().flat_map(|heard| &heard.lines);
    let gone = named.filter(|line| line.to_lowercase().contains("<gone@"));
    assert_eq!(gone.count(), 1, "the first time alone");
    assert_eq!(stage.counts.suppressed(), 2);
    let log = lines.take();
    assert_eq!(log.matches("outcome=\"suppressed\"").count(), 2, "{log}");
    assert!(!log.contains("example.net"), "{log}");
}

/// The entry is from when another server had the domain.
#[tokio::test]
async fn no_list_ends_mail_for_a_domain_that_is_hosted_here_by_now() {
    let mut stage = stage_of_the_shop("suppressed-hosted").await;
    let is_there = Arc::new(AtomicBool::new(false));
    let knows = Arc::clone(&is_there);
    let peer = Peer::new(MODERN).but(move |line| {
        let is_refused = line.starts_with("RCPT") && !knows.load(Ordering::Relaxed);
        is_refused.then(|| reply("550 5.1.1 nobody")).flatten()
    });
    stage.net.domain("example.net", 1, peer);
    let first = stage.send(&["user01@example.net"], TEXT).await;
    let status = stage.tried(first).await.status;
    assert_eq!(status, DeliveryStatus::BouncedSync);
    is_there.store(true, Ordering::Relaxed);
    stage.hosted.lock().unwrap().insert(name("example.net"));
    let second = stage.send(&["user01@example.net"], TEXT).await;
    let status = stage.tried(second).await.status;
    assert_eq!(status, DeliveryStatus::Delivered);
    assert_eq!(stage.counts.suppressed(), 0);
    stage.stop().await;
}

/// A person asked for it: that holds wherever their mail is.
#[tokio::test]
async fn an_unsubscribe_ends_mail_for_a_domain_that_is_hosted_here_too() {
    let mut stage = stage_of_the_shop("unsubscribed-hosted").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    stage.hosted.lock().unwrap().insert(name("example.net"));
    let first = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(first).await.status, DeliveryStatus::Delivered);
    let (store, now) = (&stage.scratch.store, stage.clock.now_unix_ms());
    let asked = [tabellarius_identity::Failure {
        identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
        recipient: "user01@example.net",
        cause: SuppressionCause::Unsubscribed,
        delivery: peers::delivery(first),
        code: None,
        enhanced: None,
        answer: None,
    }];
    let period = SuppressionPeriod {
        now_unix_ms: now,
        lasts: SUPPRESSION_LIST_RETENTION,
    };
    let identities = Identities::load(store).await.expect("loaded");
    let batch = Batch::new(Actor::new(Principal::System), Origin::System, now);
    let added = identities.submit_failures(store, batch, &asked, period);
    added.await.expect("committed");
    let second = stage.send(&["user01@example.net"], TEXT).await;
    assert_eq!(stage.tried(second).await.status, DeliveryStatus::Suppressed);
    stage.stop().await;
}

/// Its entry may say that nothing is to be sent: it waits.
#[tokio::test]
async fn mail_waits_while_the_suppression_list_cannot_be_read() {
    let mut stage = stage_of_the_shop("unread-list").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    let store = Arc::clone(&stage.scratch.store);
    let rename = |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        let store = Arc::clone(&store);
        async move {
            store
                .tamper(DatabaseName::Queue, sql)
                .await
                .expect("renamed")
        }
    };
    let table = IdentityFamily::TABLES.iter();
    let mut table = table.filter(|table| table.database == DatabaseKind::Queue);
    let table = table.next().expect("the lists").name;
    rename(table, "elsewhere").await;
    let number = stage.send(&["a@example.net"], TEXT).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(stage.record(number).await.status, DeliveryStatus::Queued);
    assert!(stage.net.heard().is_empty());
    rename("elsewhere", table).await;
    stage.elapse(OUTBOUND_CLAIM_LOST_PAUSE);
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    stage.stop().await;
}

#[tokio::test]
async fn what_waits_at_the_start_is_claimed_once_the_dns_can_be_asked() {
    let mut stage = Stage::open("starting").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    stage.net.starts(true);
    // What the DNS says until then.
    let silent = Dns::Unavailable {
        reason: "no nameserver yet".to_owned(),
    };
    stage.net.mail("example.net", silent);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    stage.deliver(Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(stage.record(number).await.status, DeliveryStatus::Queued);
    stage.net.mx("example.net", &[(1, "mx.example.net")]);
    stage.net.starts(false);
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, tries(&record)),
        (DeliveryStatus::Delivered, Some(1))
    );
    stage.stop().await;

    // A stop does not wait for it.
    stage.net.starts(true);
    stage.deliver(Duration::from_secs(60));
    stage.stop().await;
}

#[tokio::test]
async fn a_stop_waits_for_the_last_reply_of_a_message() {
    let mut stage = Stage::start("patience").await;
    let replies = Arc::new(AtomicBool::new(false));
    let gate = is_set(&replies);
    let peer = Peer::new(MODERN)
        .but(move |line| (line == END).then(|| Say::Once(gate.clone(), "250 ok".to_owned())));
    stage.net.domain("example.net", 1, peer);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    while stage
        .net
        .heard()
        .iter()
        .all(|heard| heard.bodies.is_empty())
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    {
        let mut stopping = std::pin::pin!(stage.stop());
        let early = tokio::time::timeout(Duration::from_millis(200), &mut stopping).await;
        assert!(early.is_err(), "it did not wait");
        replies.store(true, Ordering::Relaxed);
        stopping.await;
    }
    let record = stage.record(number).await;
    assert_eq!(
        (record.status, tries(&record)),
        (DeliveryStatus::Delivered, Some(1))
    );
    assert_eq!(stage.net.heard()[0].bodies.len(), 1);
}

#[tokio::test]
async fn a_result_that_cannot_be_committed_is_kept_and_the_message_not_sent_again() {
    let mut stage = Stage::start("commit").await;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    let number = stage.send(&["user00@example.net"], TEXT).await;
    stage.tried(number).await;
    let store = Arc::clone(&stage.scratch.store);
    let refuse = "CREATE TRIGGER refuse BEFORE INSERT ON delivery_events
                  WHEN NEW.kind = 4 BEGIN SELECT RAISE(ABORT, 'refused'); END";
    let tampered = store.tamper(DatabaseName::Queue, refuse).await;
    tampered.expect("the trigger is there");
    let number = stage.send(&["user01@example.net"], TEXT).await;
    let sent = |stage: &Stage| -> usize {
        let heard = stage.net.heard();
        heard.iter().map(|heard| heard.bodies.len()).sum()
    };
    while sent(&stage) < 2 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Past the time a claim that was lost is left alone.
    stage.elapse(Duration::from_secs(120));
    let other = stage.send(&["nobody@gone.example"], TEXT).await;
    stage.tried(other).await;
    assert_eq!(stage.record(number).await.status, DeliveryStatus::Queued);
    let tampered = store
        .tamper(DatabaseName::Queue, "DROP TRIGGER refuse")
        .await;
    tampered.expect("the trigger is gone");
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, tries(&record)),
        (DeliveryStatus::Delivered, Some(1))
    );
    assert_eq!(sent(&stage), 2);
    stage.stop().await;
}

#[tokio::test]
async fn a_message_expires_with_the_last_answer_before_it() {
    let mut stage = Stage::start("expiry").await;
    let peer = Peer::new(MODERN).but(|line| match line {
        line if line.starts_with("RCPT") => reply("451 4.7.1 greylisted"),
        _ => None,
    });
    stage.net.domain("example.net", 1, peer);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    let mut count = 1;
    let mut passed = Duration::ZERO;
    loop {
        let waited = async {
            loop {
                let record = stage.record(number).await;
                if tries(&record) == Some(count) || record.status == DeliveryStatus::Expired {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let record = tokio::time::timeout(Duration::from_secs(60), waited).await;
        assert_eq!(code(&record.expect("tried in time")), 451);
        let pause = outbound_retry_pause(count);
        if passed + pause >= LIFE {
            break;
        }
        passed += pause;
        count += 1;
        stage.elapse(pause);
    }
    stage.elapse(LIFE - passed);
    let now = stage.clock.now_unix_ms();
    while stage.record(number).await.status != DeliveryStatus::Expired {
        let expired = stage.outbound.expire(&stage.scratch.store, now).await;
        expired.expect("committed");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let events = stage.record(number).await.events;
    let before = &events[events.len() - 2];
    assert_eq!(before.kind, DeliveryStatus::Deferred);
    assert!(before.detail.answer.is_some());
    stage.stop().await;
}

#[tokio::test]
async fn nothing_leaves_while_sending_is_off() {
    let mut stage = Stage::open("off").await;
    *stage.is_on.lock().unwrap() = false;
    stage.net.domain("example.net", 1, Peer::new(MODERN));
    let number = stage.send(&["user01@example.net"], TEXT).await;
    stage.deliver(Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(stage.record(number).await.status, DeliveryStatus::Queued);
    assert!(stage.net.dialed().is_empty());
    *stage.is_on.lock().unwrap() = true;
    stage.outbound.queued();
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    stage.stop().await;
}

#[tokio::test]
async fn a_stop_waits_for_the_attempts_and_cuts_those_that_go_on() {
    let mut stage = Stage::start("stop").await;
    let peer = Peer::new(MODERN).but(|line| (line == "DATA").then_some(Say::Silence));
    stage.net.domain("example.net", 1, peer);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    while stage
        .net
        .heard()
        .first()
        .is_none_or(|heard| heard.count("DATA") == 0)
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    stage.stop_now().await;
    let record = stage.record(number).await;
    assert_eq!(
        (record.status, tries(&record)),
        (DeliveryStatus::Queued, None)
    );
    assert!(stage.net.heard()[0].bodies.is_empty());
}

#[tokio::test]
async fn ipv6_goes_first_from_its_address_and_only_when_it_may() {
    let v6: IpAddr = "2001:db8::1".parse().expect("an address");
    let from_v4: std::net::Ipv4Addr = "192.0.2.200".parse().expect("an address");
    let from_v6: std::net::Ipv6Addr = "2001:db8::200".parse().expect("an address");
    for (sources, to, from) in [
        (Sources::default(), address(1), None),
        (
            Sources {
                ipv4: Some(from_v4),
                ipv6: Some(from_v6),
            },
            v6,
            Some(IpAddr::from(from_v6)),
        ),
    ] {
        let mut stage = Stage::start("ipv6").await;
        *stage.sources.lock().unwrap() = sources;
        stage.net.mx("example.net", &[(1, "mx.example.net")]);
        stage.net.a("mx.example.net", &[address(1), v6]);
        stage.net.peer(address(1), Peer::new(MODERN));
        stage.net.peer(v6, Peer::new(MODERN));
        // One that has no other address is not refused for good.
        stage.net.mx("only6.example", &[(1, "mx.only6.example")]);
        stage.net.a("mx.only6.example", &[v6]);
        let number = stage.send(&["user01@example.net"], TEXT).await;
        assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
        let heard = stage.net.heard();
        assert_eq!((heard[0].address, heard[0].source), (Some(to), from));
        let number = stage.send(&["user01@only6.example"], TEXT).await;
        let record = stage.tried(number).await;
        match sources.ipv6 {
            Some(_) => assert_eq!(record.status, DeliveryStatus::Delivered),
            None => assert_eq!(
                (record.status, own(&record)),
                (DeliveryStatus::Deferred, OwnCause::NotReached)
            ),
        }
        stage.stop().await;
    }
}

#[tokio::test]
async fn an_attempt_goes_to_so_many_addresses_and_servers_and_no_more() {
    let mut stage = Stage::start("most").await;
    let many: Vec<IpAddr> = (1..=u8::MAX)
        .take(OUTBOUND_ADDRESSES_PER_TRY_MAX + 5)
        .map(address)
        .collect();
    stage.net.mx("example.net", &[(1, "mx.example.net")]);
    stage.net.a("mx.example.net", &many);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    stage.tried(number).await;
    assert_eq!(stage.net.dialed(), many[..OUTBOUND_ADDRESSES_PER_TRY_MAX]);

    let names: Vec<String> = (0..=OUTBOUND_SESSIONS_PER_TRY_MAX)
        .map(|server| format!("mx{server}.example.com"))
        .collect();
    let servers: Vec<(u16, &str)> = (1..).zip(names.iter().map(String::as_str)).collect();
    stage.net.mx("example.com", &servers);
    for (host, server) in (100..).zip(&names) {
        stage.net.a(server, &[address(host)]);
        let busy = Peer::new(MODERN).but(|line| match line {
            line if line.starts_with("MAIL") => reply("451 4.3.0 later"),
            _ => None,
        });
        stage.net.peer(address(host), busy);
    }
    let number = stage.send(&["user01@example.com"], TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, code(&record)),
        (DeliveryStatus::Deferred, 451)
    );
    assert_eq!(stage.net.heard().len(), OUTBOUND_SESSIONS_PER_TRY_MAX);
    stage.stop().await;
}

#[tokio::test]
async fn the_log_names_an_entry_its_outcome_and_its_code_alone() {
    let (lines, _guards) = logs::Lines::capture();
    let mut stage = Stage::start("log").await;
    let peer = Peer::new(MODERN).but(|line| match line {
        line if line.contains("<never@") => reply("550 5.1.1 secret words"),
        _ => None,
    });
    stage.net.domain("example.net", 1, peer);
    let first = stage
        .send(&["now@example.net", "never@example.net"], TEXT)
        .await;
    stage.tried(first).await;
    let gone = stage.send(&["now@gone.example"], TEXT).await;
    stage.tried(gone).await;
    stage.stop().await;
    let logged = lines.take();
    for expected in [
        "outcome=\"delivered\" code=\"250\"",
        "code=\"550\"",
        "code=\"5.1.2\"",
    ] {
        assert!(logged.contains(expected), "{expected}: {logged}");
    }
    for hidden in [
        "example.net",
        "gone.example",
        "never",
        "secret",
        "192.0.2",
        "sender",
    ] {
        assert!(!logged.contains(hidden), "{hidden}: {logged}");
    }
}

/// How a peer fails at a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fails {
    Later,
    Never,
    Closing,
    Garbage,
    Silence,
    Close,
}

const FAILURES: [Fails; 6] = [
    Fails::Later,
    Fails::Never,
    Fails::Closing,
    Fails::Garbage,
    Fails::Silence,
    Fails::Close,
];

impl Fails {
    fn say(self) -> Say {
        let text = match self {
            Self::Later => "451 4.3.0 later",
            Self::Never => "554 5.3.0 never",
            Self::Closing => "421 4.3.2 closing",
            Self::Garbage => "<html>",
            Self::Silence => return Say::Silence,
            Self::Close => return Say::Close,
        };
        Say::Reply(text.to_owned())
    }

    /// Whether `failure` is what a session makes of it.
    fn is(self, failure: &Failure) -> bool {
        match (self, failure) {
            (Self::Later, Failure::Refused(reply)) => reply.code == 451,
            (Self::Never, Failure::Refused(reply)) => reply.code == 554,
            (Self::Closing, Failure::Refused(reply)) => reply.code == 421,
            (Self::Garbage, failure) => *failure == Failure::Malformed,
            (Self::Silence, failure) => *failure == Failure::Silent,
            (Self::Close, failure) => *failure == Failure::Lost,
            _ => false,
        }
    }
}

/// Each waits for the other when all the commands go before a reply is read.
#[tokio::test]
async fn a_server_that_cannot_get_rid_of_its_replies_has_the_commands_in_parts() {
    let stage = Stage::open("parts").await;
    let writer = stage.scratch.store.outbound_spool().receive();
    let long = "o".repeat(490);
    let receivers = (0..OUTBOUND_RECIPIENTS_MAX).map(|user| Receiver {
        address: format!("{long}{user}@example.net").into(),
        notify: None,
        return_path: return_path(1, "example.org"),
    });
    let message = Unsigned {
        recipients: receivers.collect(),
        head: Vec::new(),
        text: writer.finish().await.expect("whole"),
        has_eight_bit: false,
        has_utf8_header: false,
        returned: None,
        id: None,
    };
    let message = passed_on(&stage, message).await;
    let peer = Peer::new(MODERN).but(|line| {
        let is_recipient = line.starts_with("RCPT");
        is_recipient.then(|| Say::Reply(format!("250 {}", "a".repeat(500))))
    });
    // Nothing waits for the store any more.
    tokio::time::pause();
    let (ours, theirs) = tokio::io::duplex(OUTBOUND_PIECE_BYTES + 4_096);
    Net::default().answer(peer, None, None, theirs);
    let transport = OPPORTUNISTIC;
    let opening = Opening {
        mail_host: &name(MAIL_HOST),
        server: &name("mx.example.net"),
        transport: &transport,
        groups: Some(Groups::AsSet),
        tls: &ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock)),
        may_be_ourselves: false,
    };
    let mut deadline = Deadline::start();
    let session = ClientSession::open(ours, opening, &mut deadline).await;
    let chosen: Vec<usize> = (0..OUTBOUND_RECIPIENTS_MAX).collect();
    let mut session = session.expect("a session");
    let sent = session.send(&message, &chosen, &mut deadline).await;
    let verdicts = sent.verdicts;
    assert_eq!(verdicts.len(), OUTBOUND_RECIPIENTS_MAX);
    let is_delivered = |verdict| matches!(verdict, &Verdict::Delivered(_));
    assert!(verdicts.iter().all(is_delivered), "{verdicts:?}");
}

/// What a session gives with a peer that fails as `how` at the command that
/// begins with `at`.
async fn session_with(
    message: &Outgoing<'_>,
    offers: &[&str],
    at: &'static str,
    how: Fails,
) -> Result<Transaction, Failure> {
    let peer = Peer::new(offers).but(move |line| line.starts_with(at).then(|| how.say()));
    let stream = Net::default().connect_to(peer, None, None);
    let transport = OPPORTUNISTIC;
    let tls = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock));
    let opening = Opening {
        mail_host: &name(MAIL_HOST),
        server: &name("mx.example.net"),
        transport: &transport,
        groups: Some(Groups::AsSet),
        tls: &tls,
        may_be_ourselves: false,
    };
    let mut deadline = Deadline::start();
    let session = ClientSession::open(stream, opening, &mut deadline).await;
    let mut session = session.map_err(|not_opened| not_opened.failure)?;
    Ok(session.send(message, &[0, 1], &mut deadline).await)
}

#[tokio::test]
async fn each_command_can_fail_in_each_way() {
    let stage = Stage::open("commands").await;
    let mut writer = stage.scratch.store.outbound_spool().receive();
    writer.append(TEXT.as_bytes()).await.expect("room");
    let receiver = |address: &'static str| Receiver {
        address: address.into(),
        return_path: return_path(1, "example.org"),
        notify: None,
    };
    let message = Unsigned {
        recipients: [receiver("a@example.net"), receiver("b@example.net")].into(),
        head: Vec::new(),
        text: writer.finish().await.expect("whole"),
        has_eight_bit: false,
        has_utf8_header: false,
        returned: None,
        id: None,
    };
    let message = passed_on(&stage, message).await;
    // Nothing waits for the store any more.
    tokio::time::pause();
    for offers in [&[][..], &["PIPELINING"]] {
        for how in FAILURES {
            for at in [CONNECT, "EHLO", "STARTTLS"] {
                let offers = [offers, &["STARTTLS"]].concat();
                let found = session_with(&message, &offers, at, how).await;
                if at == "EHLO" && how == Fails::Never {
                    // HELO comes instead, and no extension with it.
                    let verdicts = found.expect("a session").verdicts;
                    assert!(matches!(
                        verdicts[..],
                        [Verdict::Delivered(_), Verdict::Delivered(_)]
                    ));
                    continue;
                }
                let failure = found.expect_err("no session");
                assert!(how.is(&failure), "{at} {how:?}: {failure:?}");
            }
            for at in ["MAIL", "RCPT", "DATA", END] {
                let found = session_with(&message, offers, at, how).await;
                let found = found.expect("a session");
                assert_eq!(found.verdicts.len(), message.recipients.len());
                for verdict in &found.verdicts {
                    match verdict {
                        Verdict::Later(failure) => assert!(how.is(failure), "{at} {how:?}"),
                        Verdict::Refused(Answer::Reply(reply)) => {
                            assert_eq!((how, reply.code), (Fails::Never, 554), "{at}");
                        }
                        other => panic!("{at} {how:?}: {other:?}"),
                    }
                }
                assert_eq!(found.was_sent, at == END, "{at} {how:?}");
                let is_kept = matches!(how, Fails::Later | Fails::Never);
                assert_eq!(found.broken.is_none(), is_kept, "{at} {how:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_server_that_goes_on_for_ever_is_left_after_an_hour() {
    let peer = Peer::new(&[]).but(|line| (line == CONNECT).then_some(Say::Silence));
    tokio::time::pause();
    let begun = tokio::time::sleep(Duration::ZERO).deadline();
    let mut deadline = Deadline::start();
    let transport = OPPORTUNISTIC;
    let tls = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock));
    let mut sessions = 0;
    // Each session alone is within its own times.
    while tokio::time::sleep(Duration::ZERO).deadline() - begun < OUTBOUND_TRANSACTION_TIMEOUT {
        let stream = Net::default().connect_to(peer.clone(), None, None);
        let opening = Opening {
            mail_host: &name(MAIL_HOST),
            server: &name("mx.example.net"),
            transport: &transport,
            groups: Some(Groups::AsSet),
            tls: &tls,
            may_be_ourselves: false,
        };
        let failed = ClientSession::open(stream, opening, &mut deadline).await;
        assert_eq!(failed.expect_err("silent").failure, Failure::Silent);
        sessions += 1;
    }
    assert!(sessions > 1);
    let took = tokio::time::sleep(Duration::ZERO).deadline() - begun;
    assert!(
        took <= OUTBOUND_TRANSACTION_TIMEOUT + Duration::from_secs(1),
        "{took:?}"
    );
}

#[tokio::test]
async fn what_comes_before_the_handshake_is_not_read_after_it() {
    let mut stage = Stage::start("injected").await;
    let peer = Peer::new(MODERN).with(works()).but(|line| match line {
        "STARTTLS" => reply("220 go on\r\n250 injected"),
        _ => None,
    });
    stage.net.domain("example.net", 1, peer);
    let number = stage.send(&["user01@example.net"], TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(
        (record.status, own(&record)),
        (DeliveryStatus::Deferred, OwnCause::ConnectionLost)
    );
    stage.stop().await;
    assert_eq!(stage.net.heard()[0].count("MAIL"), 0);
}

#[tokio::test]
async fn servers_of_one_preference_are_all_tried_first_in_any_order() {
    let mut stage = Stage::start("shuffled").await;
    let mut firsts = BTreeSet::new();
    for round in 0..40 {
        let domain = format!("d{round}.example");
        stage.net.mx(
            &domain,
            &[
                (5, "a.example.net"),
                (5, "b.example.net"),
                (9, "c.example.net"),
            ],
        );
        for (host, server) in (1..).zip(["a.example.net", "b.example.net", "c.example.net"]) {
            stage.net.a(server, &[address(host)]);
        }
        let before = stage.net.dialed().len();
        let number = stage.send(&[&format!("user01@{domain}")], TEXT).await;
        stage.tried(number).await;
        let dialed = stage.net.dialed().split_off(before);
        assert_eq!((dialed.len(), dialed[2]), (3, address(3)));
        firsts.insert(dialed[0]);
    }
    assert_eq!(firsts, BTreeSet::from([address(1), address(2)]));
    stage.stop().await;
}
