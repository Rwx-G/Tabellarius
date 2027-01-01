//! What follows a handshake with a mail server that failed (story 5.8): with
//! classical groups, in plaintext where nothing forbids it, and by memory.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
#[path = "peers/policies.rs"]
#[expect(dead_code, reason = "the tests under a policy use the rest")]
mod held;
#[expect(dead_code, reason = "the other tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::sync::Arc;
use std::time::Duration;

use held::{
    DOMAIN, FIRST, MODERN, SECOND, TEXT, TO, answer, authorities, good, kind, servers, waits_for,
};
use peers::{
    CONNECT, Conversation, END, MAIL_HOST, Net, Peer, Say, Shake, Stage, Tls, address, der,
    message, name, reply, shows, shows_with_groups,
};
use tabellarius_crypto::sha256;
use tabellarius_dns::rdata::TLSA;
use tabellarius_dns::{Dane, TlsaRecords};
use tabellarius_queue::{
    Answer, AppliedPolicy, Attempt, DeliveryRecord, DeliveryStatus, Downgrade, FallbackCause,
    OwnCause, Protection, TlsFailureKind, TlsFallback, TlsRequirement, TlsWay,
};
use tabellarius_store::{DatabaseName, PausePoint};
use tabellarius_types::Clock;
use tabellarius_types::limits::{
    OUTBOUND_ADDRESSES_PER_TRY_MAX, TLS_FALLBACK_RETENTION, outbound_retry_pause,
};
use tabellarius_types::mta_sts::MtaStsMode;

const HYBRID: &str = "X25519MLKEM768";
const BY_FAILURE: FallbackCause = FallbackCause::Failure;
const BY_MEMORY: FallbackCause = FallbackCause::Memory;

/// What holds for the connection to a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// Nothing.
    Free,
    /// The message requires TLS.
    Required,
    Testing,
    Enforced,
    Dane,
    /// The server has TLSA records, and none can be used.
    UnusableRecords,
}

impl Held {
    const ALL: [Self; 6] = [
        Self::Free,
        Self::Required,
        Self::Testing,
        Self::Enforced,
        Self::Dane,
        Self::UnusableRecords,
    ];

    /// Whether the mail may go in plaintext, by the words of the story.
    fn allows_plaintext(self) -> bool {
        matches!(self, Self::Free | Self::Testing)
    }

    /// Why a message waits whose handshakes failed.
    fn cause(self) -> OwnCause {
        match self {
            Self::Free | Self::Required | Self::Testing => OwnCause::TlsFailed,
            Self::Enforced => OwnCause::MtaStsUnmet,
            Self::Dane | Self::UnusableRecords => OwnCause::DaneUnmet,
        }
    }

    fn requirement(self) -> TlsRequirement {
        match self {
            Self::Required => TlsRequirement::Required,
            _ => TlsRequirement::Opportunistic,
        }
    }

    /// Has this hold for `domain`, whose server `host` shows the certificate
    /// `pem`.
    fn hold(self, net: &Net, domain: &str, host: &str, pem: &str) {
        let records = |record| {
            let (base, records) = (host.to_owned(), vec![record]);
            Ok(Dane::Applies(TlsaRecords { base, records }))
        };
        match self {
            Self::Free | Self::Required => {}
            Self::Testing => net.policy(domain, MtaStsMode::Testing, &[host]),
            Self::Enforced => net.policy(domain, MtaStsMode::Enforce, &[host]),
            Self::Dane => {
                let digest = sha256(&der(pem)).to_vec();
                let record = TLSA::new(3.into(), 0.into(), 1.into(), digest);
                net.dane(host, records(record));
            }
            Self::UnusableRecords => {
                let record = TLSA::new(1.into(), 1.into(), 1.into(), vec![7; 32]);
                net.dane(host, records(record));
            }
        }
    }
}

/// A server with TLS, whose handshakes go so.
fn shaking(host: &str, long: Shake, short: Shake) -> (Peer, String) {
    let (tls, pem) = shows(host, |_| ());
    (Peer::new(MODERN).with(tls.by_length(long, short)), pem)
}

/// A stage where `held` holds for [`DOMAIN`], whose one server is `peer`.
async fn stage_with(test: &str, held: Held, (peer, pem): (Peer, String)) -> Stage {
    let stage = Stage::start(test).await;
    let authority = authorities(std::slice::from_ref(&pem)).await;
    stage.net.trust(Some(authority));
    servers(&stage.net, vec![(FIRST, peer)]);
    held.hold(&stage.net, DOMAIN, FIRST, &pem);
    stage
}

async fn send(stage: &Stage, held: Held, to: &[&str]) -> u64 {
    let now = stage.clock.now_unix_ms();
    let text = TEXT.as_bytes();
    stage
        .queue(message(to, text, held.requirement(), now))
        .await
}

/// Sends a message, and returns its record and what each connection for it was
/// made with.
async fn deliver(stage: &Stage, held: Held) -> (DeliveryRecord, Vec<Attempt>) {
    let number = send(stage, held, TO).await;
    let record = stage.tried(number).await;
    let attempts = stage.addresses(number, 1).await;
    (record, attempts)
}

fn ways(attempts: &[Attempt]) -> Vec<TlsWay> {
    attempts.iter().map(|attempt| attempt.detail.way).collect()
}

fn group(attempt: &Attempt) -> Option<&str> {
    match &attempt.detail.protection {
        Protection::Tls { group, .. } => group.as_deref(),
        other => panic!("{other:?}"),
    }
}

async fn remembered(stage: &Stage, host: &str) -> Option<TlsFallback> {
    let now = stage.clock.now_unix_ms();
    let store = &stage.scratch.store;
    let read = stage.fallbacks.read(store, &name(host), now).await;
    read.expect("readable")
}

async fn remember(stage: &Stage, host: &str, way: TlsFallback) {
    let now = stage.clock.now_unix_ms();
    let store = &stage.scratch.store;
    let kept = stage.fallbacks.remember(store, &name(host), way, now).await;
    kept.expect("kept");
}

/// Whether a message was asked to be taken without TLS.
fn is_mail_in_plaintext(heard: &Conversation) -> bool {
    !heard.is_over_tls && heard.count("MAIL") > 0
}

#[tokio::test]
async fn a_server_of_today_has_the_hybrid_group_in_one_connection() {
    let mut stage = stage_with("modern", Held::Free, good(FIRST)).await;
    let (record, attempts) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    assert_eq!(ways(&attempts), [TlsWay::Offered]);
    assert_eq!(group(&attempts[0]), Some(HYBRID));
    assert_eq!(remembered(&stage, FIRST).await, None);
    stage.stop().await;
    assert_eq!(stage.net.dialed().len(), 1);
}

#[tokio::test]
async fn a_server_that_a_long_first_message_does_not_reach_has_classical_groups_under_any_policy() {
    use Shake::{Alert, Cut, CutAfter, Silent, SilentAfter, Works};
    for held in Held::ALL {
        for long in [Cut, Silent, Alert, CutAfter, SilentAfter] {
            let case = format!("{held:?} {long:?}");
            let peer = shaking(FIRST, long, Works);
            let mut stage = stage_with("middlebox", held, peer).await;
            let (record, attempts) = deliver(&stage, held).await;
            assert_eq!(record.status, DeliveryStatus::Delivered, "{case}");
            let tried = [TlsWay::Offered, TlsWay::Classical(BY_FAILURE)];
            assert_eq!(ways(&attempts), tried, "{case}");
            let first = &attempts[0].detail;
            assert!(matches!(first.protection, Protection::Failed { .. }));
            let with = group(&attempts[1]);
            assert!(with.is_some() && with != Some(HYBRID), "{case}: {with:?}");
            let kept = remembered(&stage, FIRST).await;
            assert_eq!(kept, Some(TlsFallback::Classical), "{case}");

            // The next one is spared the first connection, and uses none that waits.
            stage.elapse(Duration::from_secs(3_600));
            let (record, attempts) = deliver(&stage, held).await;
            assert_eq!(record.status, DeliveryStatus::Delivered, "{case}");
            assert_eq!(ways(&attempts), [TlsWay::Classical(BY_MEMORY)], "{case}");
            stage.stop().await;
            let heard = stage.net.heard();
            let lengths: Vec<_> = heard.iter().map(|heard| heard.was_long).collect();
            assert_eq!(lengths, [Some(true), Some(false), Some(false)], "{case}");
            assert!(!heard.iter().any(is_mail_in_plaintext), "{case}");
        }
    }
}

#[tokio::test]
async fn a_server_of_old_tls_alone_has_plaintext_at_once_where_nothing_asks_for_tls() {
    for held in Held::ALL {
        let (peer, pem) = (Peer::new(MODERN).with(Tls::Old), good(FIRST).1);
        let mut stage = stage_with("old", held, (peer, pem)).await;
        let (record, attempts) = deliver(&stage, held).await;
        let first = &attempts[0].detail;
        assert!(matches!(first.protection, Protection::Failed { .. }));
        let of_testing = first.failure.as_ref().map(|failure| failure.kind);
        assert!(of_testing.is_some(), "{held:?}");
        let kept = remembered(&stage, FIRST).await;
        if !held.allows_plaintext() {
            assert!(waits_for(&record, held.cause()), "{held:?}: {record:?}");
            assert_eq!(ways(&attempts), [TlsWay::Offered], "{held:?}");
            assert_eq!(kept, None, "{held:?}");
            stage.stop().await;
            assert_eq!(stage.net.dialed().len(), 1, "{held:?}");
            continue;
        }
        assert_eq!(record.status, DeliveryStatus::Delivered, "{held:?}");
        let tried = [TlsWay::Offered, TlsWay::Plaintext(BY_FAILURE)];
        assert_eq!(ways(&attempts), tried, "{held:?}");
        let second = &attempts[1].detail;
        let plaintext = Protection::Plaintext(Downgrade::Fallback);
        assert_eq!(second.protection, plaintext);
        assert_eq!(kept, Some(TlsFallback::Plaintext), "{held:?}");

        stage.elapse(Duration::from_secs(3_600));
        let (record, attempts) = deliver(&stage, held).await;
        assert_eq!(record.status, DeliveryStatus::Delivered, "{held:?}");
        assert_eq!(ways(&attempts), [TlsWay::Plaintext(BY_MEMORY)], "{held:?}");
        // A policy that is tested has it recorded that there was no TLS.
        let recorded = kind(&attempts[0].detail);
        let expected = (held == Held::Testing).then_some(TlsFailureKind::ValidationFailure);
        assert_eq!(recorded, expected, "{held:?}");
        stage.stop().await;
        let heard = stage.net.heard();
        let asked: Vec<_> = heard.iter().map(|heard| heard.count("STARTTLS")).collect();
        assert_eq!(asked, [1, 0, 0], "{held:?}");
        assert_eq!(
            stage
                .counts
                .of("Connected(Plaintext(Fallback), Plaintext(Failure))"),
            1
        );
        assert_eq!(
            stage
                .counts
                .of("Connected(Plaintext(Fallback), Plaintext(Memory))"),
            1
        );
    }
}

#[tokio::test]
async fn a_server_that_takes_no_starttls_has_plaintext_and_is_asked_again() {
    for held in [Held::Free, Held::Enforced] {
        let (peer, pem) = good(FIRST);
        let refusing = peer.but(|line| match line {
            "STARTTLS" => reply("454 4.7.0 not now"),
            _ => None,
        });
        let mut stage = stage_with("454", held, (refusing, pem)).await;
        let (record, attempts) = deliver(&stage, held).await;
        assert_eq!(remembered(&stage, FIRST).await, None);
        if held.allows_plaintext() {
            assert_eq!(record.status, DeliveryStatus::Delivered);
            let tried = [TlsWay::Offered, TlsWay::Plaintext(BY_FAILURE)];
            assert_eq!(ways(&attempts), tried);
            stage.elapse(Duration::from_secs(3_600));
            let (_, attempts) = deliver(&stage, held).await;
            assert_eq!(ways(&attempts), tried, "once more");
        } else {
            assert!(waits_for(&record, held.cause()), "{record:?}");
            assert_eq!(ways(&attempts), [TlsWay::Offered]);
        }
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_handshake_that_anybody_could_disturb_exposes_one_attempt() {
    for fault in [
        Shake::Cut,
        Shake::Silent,
        Shake::Alert,
        Shake::CutAfter,
        Shake::SilentAfter,
    ] {
        for held in [Held::Free, Held::Dane] {
            let peer = shaking(FIRST, fault, fault);
            let mut stage = stage_with("disturbed", held, peer).await;
            let (record, attempts) = deliver(&stage, held).await;
            let mut tried = vec![TlsWay::Offered, TlsWay::Classical(BY_FAILURE)];
            if held.allows_plaintext() {
                tried.push(TlsWay::Plaintext(BY_FAILURE));
                assert_eq!(record.status, DeliveryStatus::Delivered, "{fault:?}");
            } else {
                assert!(waits_for(&record, held.cause()), "{fault:?}: {record:?}");
            }
            assert_eq!(ways(&attempts), tried, "{fault:?}");
            for way in [TlsWay::Offered, TlsWay::Classical(BY_FAILURE)] {
                assert_eq!(stage.counts.failed_with(way), 1, "{fault:?}: {way:?}");
            }
            assert_eq!(stage.counts.of("Judged("), 1, "{fault:?}: one address");
            assert_eq!(remembered(&stage, FIRST).await, None, "{fault:?}");

            // Nobody does any more.
            let (peer, _) = good(FIRST);
            stage.net.peer(address(1), peer);
            stage.elapse(Duration::from_secs(3_600));
            let (_, attempts) = deliver(&stage, Held::Free).await;
            assert_eq!(ways(&attempts)[0], TlsWay::Offered, "{fault:?}");
            stage.stop().await;
        }
    }
}

#[tokio::test]
async fn a_version_that_is_refused_with_classical_groups_alone_is_remembered_too() {
    let peer = shaking(FIRST, Shake::Cut, Shake::Version);
    let mut stage = stage_with("cut-then-version", Held::Free, peer).await;
    let (record, attempts) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let tried = [
        TlsWay::Offered,
        TlsWay::Classical(BY_FAILURE),
        TlsWay::Plaintext(BY_FAILURE),
    ];
    assert_eq!(ways(&attempts), tried);
    let kept = remembered(&stage, FIRST).await;
    assert_eq!(kept, Some(TlsFallback::Plaintext));
    stage.stop().await;
}

/// What a server that wants TLS says without, and to which command.
const WANTS_TLS: [(&str, &str); 4] = [
    ("MAIL", "530 5.7.0 STARTTLS first"),
    ("MAIL", "451 4.7.1 not so"),
    ("EHLO", "554 5.7.0 not so"),
    ("EHLO", "450 4.7.0 not so"),
];

/// A server of old TLS alone, which refuses a session in plaintext at `at` with
/// `said`.
fn wants_tls(at: &'static str, said: &'static str) -> Peer {
    let greets = std::sync::atomic::AtomicUsize::new(0);
    Peer::new(MODERN).with(Tls::Old).but(move |line| {
        use std::sync::atomic::Ordering::Relaxed;
        if line == CONNECT {
            greets.fetch_add(1, Relaxed);
        }
        // The first session has to come as far as `STARTTLS`.
        let is_plaintext = greets.load(Relaxed) > 1;
        (is_plaintext && line.starts_with(at)).then(|| Say::Reply(said.to_owned()))
    })
}

#[tokio::test]
async fn a_server_that_refuses_plaintext_after_tls_failed_has_no_message_bounce() {
    for (at, said) in WANTS_TLS {
        for is_by_memory in [false, true] {
            let case = format!("{at} {said} {is_by_memory}");
            let (peer, pem) = (wants_tls(at, said), good(FIRST).1);
            let mut stage = stage_with("wants-tls", Held::Free, (peer.clone(), pem)).await;
            if is_by_memory {
                remember(&stage, FIRST, TlsFallback::Plaintext).await;
                // The first session, which is none of a message.
                drop(stage.net.connect_to(peer, None, None));
                while stage.net.heard().is_empty() {
                    tokio::task::yield_now().await;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let (record, attempts) = deliver(&stage, Held::Free).await;
            assert!(
                waits_for(&record, OwnCause::TlsFailed),
                "{case}: {record:?}"
            );
            let last = attempts.last().expect("a connection");
            let cause = if is_by_memory { BY_MEMORY } else { BY_FAILURE };
            assert_eq!(last.detail.way, TlsWay::Plaintext(cause), "{case}");
            // The history has what it said.
            let Some(Answer::Reply(heard)) = &last.detail.answer else {
                panic!("{case}: {last:?}");
            };
            assert_eq!(heard.code.to_string(), said[..3], "{case}");
            assert_eq!(remembered(&stage, FIRST).await, None, "{case}");
            stage.stop().await;
        }
    }
}

#[tokio::test]
async fn what_a_server_says_over_tls_is_no_failure_of_tls() {
    for (said, cause) in [
        ("421 4.3.0 later", None),
        ("what?", Some(OwnCause::ConnectionLost)),
    ] {
        let greets = std::sync::atomic::AtomicUsize::new(0);
        let (peer, pem) = good(FIRST);
        let peer = peer.but(move |line| {
            use std::sync::atomic::Ordering::Relaxed;
            // The second one comes over TLS.
            let is_over_tls = line.starts_with("EHLO") && greets.fetch_add(1, Relaxed) == 1;
            is_over_tls.then(|| Say::Reply(said.to_owned()))
        });
        let mut stage = stage_with("says-over-tls", Held::Free, (peer, pem)).await;
        let (record, attempts) = deliver(&stage, Held::Free).await;
        assert_eq!(record.status, DeliveryStatus::Deferred, "{said}");
        match (cause, answer(&record)) {
            (None, Answer::Reply(reply)) => assert_eq!(reply.code, 421),
            (Some(cause), Answer::Own(own)) => assert_eq!(own, cause),
            (_, other) => panic!("{said}: {other:?}"),
        }
        assert_eq!(ways(&attempts), [TlsWay::Offered], "{said}");
        assert_eq!(remembered(&stage, FIRST).await, None, "{said}");
        stage.stop().await;
        assert_eq!(stage.net.dialed().len(), 1, "{said}");
    }
}

#[tokio::test]
async fn a_recipient_who_is_refused_in_plaintext_after_tls_failed_bounces() {
    let nobody = Peer::new(MODERN).with(Tls::Old).but(|line| match line {
        line if line.starts_with("RCPT") => reply("550 5.1.1 nobody"),
        _ => None,
    });
    let mut stage = stage_with("nobody", Held::Free, (nobody, good(FIRST).1)).await;
    let (record, _) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::BouncedSync);
    assert!(matches!(answer(&record), Answer::Reply(reply) if reply.code == 550));
    // It took the sender.
    let kept = remembered(&stage, FIRST).await;
    assert_eq!(kept, Some(TlsFallback::Plaintext));
    stage.stop().await;
}

/// Whoever stops the server before the results are committed has the message sent
/// again: nothing may come between.
#[tokio::test]
async fn that_plaintext_works_is_learned_after_the_delivery_is_committed() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let mut stage = Stage::start("learned-last").await;
    let store = Arc::clone(&stage.scratch.store);
    let peer = Peer::new(MODERN).with(Tls::Old).but(move |line| {
        if line == END {
            store.arm_pause(POINT).expect("open");
        }
        None
    });
    servers(&stage.net, vec![(FIRST, peer)]);
    let number = send(&stage, Held::Free, TO).await;
    let store = &stage.scratch.store;
    while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(remembered(&stage, FIRST).await, None, "before the commit");
    store.release_pause(POINT).expect("open");
    let record = stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    // The rows come last.
    stage.addresses(number, 2).await;
    let kept = remembered(&stage, FIRST).await;
    assert_eq!(kept, Some(TlsFallback::Plaintext));
    stage.stop().await;
}

/// The failure of TLS before is no reason to wait: the server was reached, and it
/// lacks what the message needs.
#[tokio::test]
async fn what_a_server_lacks_ends_a_message_though_a_handshake_failed_before() {
    let offers: Vec<&str> = MODERN
        .iter()
        .copied()
        .filter(|offer| *offer != "SMTPUTF8")
        .collect();
    let (tls, pem) = shows(FIRST, |_| ());
    let boxed = tls.by_length(Shake::Cut, Shake::Works);
    for tls in [Tls::Old, boxed] {
        let peer = (Peer::new(&offers).with(tls), pem.clone());
        let mut stage = stage_with("lacks", Held::Free, peer).await;
        let number = send(&stage, Held::Free, &["us\u{e9}r@example.net"]).await;
        let record = stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::BouncedSync, "{record:?}");
        assert_eq!(answer(&record), Answer::Own(OwnCause::Utf8Missing));
        stage.stop().await;
    }
}

/// A server that has the first transaction of each session, and answers the sender
/// of the next one with `then`.
fn has_one(peer: Peer, then: Say) -> Peer {
    let senders = std::sync::atomic::AtomicUsize::new(0);
    peer.but(move |line| {
        use std::sync::atomic::Ordering::Relaxed;
        if line == CONNECT {
            senders.store(0, Relaxed);
        }
        let is_next = line.starts_with("MAIL") && senders.fetch_add(1, Relaxed) > 0;
        is_next.then(|| then.clone())
    })
}

const THREE: [&str; 3] = [
    "user01@example.net",
    "user02@example.net",
    "user03@example.net",
];

#[tokio::test]
async fn a_handshake_that_failed_takes_no_turn_and_no_try_from_those_who_wait() {
    let old = (Peer::new(MODERN).with(Tls::Old), good(FIRST).1);
    let boxed = shaking(FIRST, Shake::Cut, Shake::Works);
    for (held, (peer, pem), by_failure, by_memory) in [
        (
            Held::Free,
            old,
            TlsWay::Plaintext(BY_FAILURE),
            TlsWay::Plaintext(BY_MEMORY),
        ),
        (
            Held::Enforced,
            boxed,
            TlsWay::Classical(BY_FAILURE),
            TlsWay::Classical(BY_MEMORY),
        ),
    ] {
        let peer = has_one(peer, Say::Close);
        let mut stage = stage_with("turns-by-ways", held, (peer, pem)).await;
        let first = send(&stage, held, &THREE).await;
        for number in first..first + 3 {
            let record = stage.tried(number).await;
            let found = (
                record.status,
                record
                    .events
                    .iter()
                    .filter_map(|event| event.detail.number)
                    .max(),
            );
            assert_eq!(found, (DeliveryStatus::Delivered, Some(1)), "{held:?}");
        }
        let attempts = stage.addresses(first, 2).await;
        assert_eq!(ways(&attempts), [TlsWay::Offered, by_failure]);
        for number in [first + 1, first + 2] {
            let attempts = stage.addresses(number, 1).await;
            let last = attempts.last().expect("one").detail.way;
            assert_eq!(last, by_memory, "{held:?}");
        }
        stage.stop().await;
        assert_eq!(stage.net.dialed().len(), 4, "{held:?}");
    }
}

/// The handshake that failed is not why: the session after it was there.
#[tokio::test]
async fn who_had_no_turn_after_a_handshake_failed_waits_for_that_reason() {
    for (held, short) in [(Held::Free, Shake::Cut), (Held::Enforced, Shake::Works)] {
        let (peer, pem) = shaking(FIRST, Shake::Cut, short);
        let closes = peer.but(|line| line.starts_with("RCPT").then_some(Say::Close));
        let mut stage = stage_with("no-turn", held, (closes, pem)).await;
        let first = send(&stage, held, &THREE).await;
        let causes = [OwnCause::ConnectionLost, OwnCause::NoTurn, OwnCause::NoTurn];
        for (number, cause) in (first..).zip(causes) {
            let record = stage.tried(number).await;
            assert!(waits_for(&record, cause), "{held:?}: {record:?}");
        }
        stage.stop().await;
    }
}

/// It takes mail in plaintext, so what it says of another sender is no wish for
/// TLS.
#[tokio::test]
async fn a_sender_that_is_refused_after_another_was_taken_in_plaintext_bounces() {
    let old = Peer::new(MODERN).with(Tls::Old);
    let refusal = Say::Reply("550 5.7.1 not you".to_owned());
    let peer = (has_one(old, refusal), good(FIRST).1);
    let mut stage = stage_with("second-sender", Held::Free, peer).await;
    let first = send(&stage, Held::Free, &THREE[..2]).await;
    let taken = stage.tried(first).await;
    assert_eq!(taken.status, DeliveryStatus::Delivered);
    let refused = stage.tried(first + 1).await;
    assert_eq!(refused.status, DeliveryStatus::BouncedSync);
    let kept = remembered(&stage, FIRST).await;
    assert_eq!(kept, Some(TlsFallback::Plaintext));
    stage.stop().await;
}

#[tokio::test]
async fn plaintext_that_is_remembered_counts_for_nothing_under_a_policy() {
    for held in Held::ALL
        .into_iter()
        .filter(|held| !held.allows_plaintext())
    {
        let mut stage = stage_with("ignored", held, good(FIRST)).await;
        remember(&stage, FIRST, TlsFallback::Plaintext).await;
        let (record, attempts) = deliver(&stage, held).await;
        assert_eq!(record.status, DeliveryStatus::Delivered, "{held:?}");
        assert_eq!(ways(&attempts), [TlsWay::Offered], "{held:?}");
        // TLS works there, so that it does not is forgotten for everybody.
        assert_eq!(remembered(&stage, FIRST).await, None, "{held:?}");
        stage.net.mx("example.com", &[(1, FIRST)]);
        if matches!(held, Held::Required | Held::Enforced) {
            let number = send(&stage, Held::Free, &["user01@example.com"]).await;
            let record = stage.tried(number).await;
            assert_eq!(record.status, DeliveryStatus::Delivered);
            let attempts = stage.addresses(number, 1).await;
            assert_eq!(ways(&attempts), [TlsWay::Offered], "{held:?}");
        }
        stage.stop().await;
        assert!(!stage.net.heard().iter().any(is_mail_in_plaintext));
    }
}

#[tokio::test]
async fn on_the_eighth_day_tls_is_offered_again() {
    for way in [TlsFallback::Classical, TlsFallback::Plaintext] {
        let mut stage = stage_with("eighth-day", Held::Free, good(FIRST)).await;
        remember(&stage, FIRST, way).await;
        stage.elapse(TLS_FALLBACK_RETENTION - Duration::from_secs(3_600));
        let (_, attempts) = deliver(&stage, Held::Free).await;
        let by_memory = match way {
            TlsFallback::Classical => TlsWay::Classical(BY_MEMORY),
            TlsFallback::Plaintext => TlsWay::Plaintext(BY_MEMORY),
        };
        assert_eq!(ways(&attempts), [by_memory]);
        // That it was used does not make it last.
        stage.elapse(Duration::from_secs(3_600));
        let (_, attempts) = deliver(&stage, Held::Free).await;
        assert_eq!(ways(&attempts), [TlsWay::Offered]);
        stage.stop().await;
    }
}

#[tokio::test]
async fn classical_groups_that_fail_by_memory_leave_their_turn_to_the_others() {
    for (long, short, tried, kept) in [
        (
            Shake::Works,
            Shake::Cut,
            vec![TlsWay::Classical(BY_MEMORY), TlsWay::Offered],
            None,
        ),
        (
            Shake::Cut,
            Shake::Cut,
            vec![
                TlsWay::Classical(BY_MEMORY),
                TlsWay::Offered,
                TlsWay::Plaintext(BY_FAILURE),
            ],
            None,
        ),
        (
            Shake::Works,
            Shake::Version,
            vec![TlsWay::Classical(BY_MEMORY), TlsWay::Plaintext(BY_FAILURE)],
            Some(TlsFallback::Plaintext),
        ),
    ] {
        let peer = shaking(FIRST, long, short);
        let mut stage = stage_with("forgotten", Held::Free, peer).await;
        remember(&stage, FIRST, TlsFallback::Classical).await;
        let (record, attempts) = deliver(&stage, Held::Free).await;
        assert_eq!(record.status, DeliveryStatus::Delivered);
        assert_eq!(ways(&attempts), tried);
        assert_eq!(remembered(&stage, FIRST).await, kept);
        stage.stop().await;
    }
}

#[tokio::test]
async fn without_a_hybrid_group_there_is_nothing_to_leave_out() {
    let peer = shaking(FIRST, Shake::Cut, Shake::Cut);
    let mut stage = stage_with("no-hybrid", Held::Free, peer).await;
    "X25519,secp256r1".clone_into(&mut stage.policy.lock().unwrap().groups);
    let (record, attempts) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let tried = [TlsWay::Offered, TlsWay::Plaintext(BY_FAILURE)];
    assert_eq!(ways(&attempts), tried);
    stage.stop().await;
}

/// The server knows P-256 alone. A setting without it has the mail go over TLS all
/// the same where it would go in plaintext, and wait where it would not.
#[tokio::test]
async fn a_group_that_is_not_set_is_offered_before_plaintext_and_under_no_policy() {
    for held in Held::ALL {
        for (groups, tried) in [
            ("X25519", vec![TlsWay::Offered]),
            (
                "X25519MLKEM768,X25519",
                vec![TlsWay::Offered, TlsWay::Classical(BY_FAILURE)],
            ),
        ] {
            let case = format!("{held:?} {groups}");
            let (tls, pem) = shows_with_groups(FIRST, "secp256r1");
            let peer = (Peer::new(MODERN).with(tls), pem);
            let mut stage = stage_with("other-group", held, peer).await;
            groups.clone_into(&mut stage.policy.lock().unwrap().groups);
            let (record, attempts) = deliver(&stage, held).await;
            assert_eq!(ways(&attempts), tried, "{case}");
            if held.allows_plaintext() {
                assert_eq!(record.status, DeliveryStatus::Delivered, "{case}");
                let last = attempts.last().expect("one");
                assert_eq!(group(last), Some("secp256r1"), "{case}");
            } else {
                assert!(waits_for(&record, held.cause()), "{case}: {record:?}");
            }
            stage.stop().await;
            assert!(!stage.net.heard().iter().any(is_mail_in_plaintext));
        }
    }
}

/// That it took no connection any more tells less than why TLS failed.
#[tokio::test]
async fn a_server_that_is_gone_after_a_handshake_failed_is_tried_no_further() {
    for held in Held::ALL {
        let (peer, pem) = shaking(FIRST, Shake::Cut, Shake::Works);
        let mut stage = Stage::start("gone").await;
        let net = stage.net.clone();
        let peer = peer.but(move |line| {
            if line == "STARTTLS" {
                net.refuse(address(1));
            }
            None
        });
        let authority = authorities(std::slice::from_ref(&pem)).await;
        stage.net.trust(Some(authority));
        servers(&stage.net, vec![(FIRST, peer)]);
        held.hold(&stage.net, DOMAIN, FIRST, &pem);
        let (record, attempts) = deliver(&stage, held).await;
        assert!(waits_for(&record, held.cause()), "{held:?}: {record:?}");
        let tried = [TlsWay::Offered, TlsWay::Classical(BY_FAILURE)];
        assert_eq!(ways(&attempts), tried, "{held:?}");
        assert_eq!(attempts[1].detail.protection, Protection::Undecided);
        assert_eq!(remembered(&stage, FIRST).await, None, "{held:?}");
        stage.stop().await;
    }
}

#[tokio::test]
async fn another_server_that_takes_no_connection_does_not_hide_why_tls_failed() {
    let (peer, _) = shaking(FIRST, Shake::Cut, Shake::Cut);
    let mut stage = Stage::start("second-gone").await;
    servers(&stage.net, vec![(FIRST, peer.clone()), (SECOND, peer)]);
    stage.net.refuse(address(2));
    let (record, attempts) = deliver(&stage, Held::Required).await;
    let last = attempts.last().expect("one");
    assert_eq!(last.detail.answer, Some(Answer::Own(OwnCause::NotReached)));
    assert!(waits_for(&record, OwnCause::TlsFailed), "{record:?}");
    stage.stop().await;
}

/// Who cut the handshake can say that too, and a message ends with it.
#[tokio::test]
async fn a_server_that_calls_itself_by_our_name_after_tls_failed_has_no_message_bounce() {
    let greets = std::sync::atomic::AtomicUsize::new(0);
    let old = Peer::new(MODERN).with(Tls::Old).but(move |line| {
        let order = std::sync::atomic::Ordering::Relaxed;
        let is_second = line == CONNECT && greets.fetch_add(1, order) == 1;
        is_second.then(|| Say::Reply(format!("220 {MAIL_HOST} ESMTP")))
    });
    let peer = (old, good(FIRST).1);
    let mut stage = stage_with("our-name", Held::Free, peer).await;
    let (record, attempts) = deliver(&stage, Held::Free).await;
    assert_eq!(
        ways(&attempts),
        [TlsWay::Offered, TlsWay::Plaintext(BY_FAILURE)]
    );
    assert!(waits_for(&record, OwnCause::TlsFailed), "{record:?}");
    stage.stop().await;
}

/// Each recipient has a sender of its own, and thus a transaction.
#[tokio::test]
async fn a_connection_is_counted_once_for_all_its_transactions() {
    for (peer, last) in [
        (good(FIRST).0, "Connected(Tls"),
        (
            Peer::new(MODERN).with(Tls::Old),
            "Connected(Plaintext(Fallback), Plaintext(Failure))",
        ),
    ] {
        let peer = (peer, good(FIRST).1);
        let mut stage = stage_with("counted", Held::Free, peer).await;
        let first = send(&stage, Held::Free, &THREE).await;
        for number in first..first + 3 {
            let record = stage.tried(number).await;
            assert_eq!(record.status, DeliveryStatus::Delivered);
        }
        stage.stop().await;
        let heard = stage.net.heard();
        let transactions: usize = heard.iter().map(|heard| heard.count("MAIL")).sum();
        assert_eq!(transactions, THREE.len());
        assert_eq!(stage.counts.of(last), 1, "{last}");
        assert_eq!(stage.counts.of("Connected("), heard.len(), "{last}");
    }
}

/// A server of old TLS alone that refuses the sender number `refused`, from 1, of
/// all it hears.
fn refusing_sender(refused: usize) -> (Peer, String) {
    let senders = std::sync::atomic::AtomicUsize::new(1);
    let peer = Peer::new(MODERN).with(Tls::Old).but(move |line| {
        let order = std::sync::atomic::Ordering::Relaxed;
        let is_it = line.starts_with("MAIL") && senders.fetch_add(1, order) == refused;
        is_it.then(|| Say::Reply("550 5.7.1 not you".to_owned()))
    });
    (peer, good(FIRST).1)
}

#[tokio::test]
async fn that_plaintext_works_is_learned_from_any_transaction_of_a_session() {
    let mut stage = stage_with("second-works", Held::Free, refusing_sender(1)).await;
    let first = send(&stage, Held::Free, &THREE[..2]).await;
    let refused = stage.tried(first).await;
    assert!(waits_for(&refused, OwnCause::TlsFailed), "{refused:?}");
    let taken = stage.tried(first + 1).await;
    assert_eq!(taken.status, DeliveryStatus::Delivered);
    // The rows come last.
    stage.addresses(first + 1, 1).await;
    let kept = remembered(&stage, FIRST).await;
    assert_eq!(kept, Some(TlsFallback::Plaintext));
    stage.stop().await;
}

#[tokio::test]
async fn a_sender_refused_over_a_connection_that_took_another_does_not_forget_plaintext() {
    let mut stage = stage_with("idle-refused", Held::Free, refusing_sender(2)).await;
    remember(&stage, FIRST, TlsFallback::Plaintext).await;
    let (record, _) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let (record, attempts) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::BouncedSync);
    assert_eq!(ways(&attempts), [TlsWay::Plaintext(BY_MEMORY)]);
    let kept = remembered(&stage, FIRST).await;
    assert_eq!(kept, Some(TlsFallback::Plaintext));
    stage.stop().await;
    assert_eq!(stage.net.dialed().len(), 1, "it was used again");
}

#[tokio::test]
async fn the_connections_to_one_address_count_as_one() {
    let (peer, _) = shaking(FIRST, Shake::Cut, Shake::Cut);
    let refusing = peer.but(|line| match line {
        line if line.starts_with("MAIL") => reply("451 4.7.1 later"),
        _ => None,
    });
    let cut = shaking(FIRST, Shake::Cut, Shake::Cut).0;
    let mut stage = Stage::start("one-address").await;
    stage.net.mx(DOMAIN, &[(1, FIRST), (2, SECOND)]);
    // No address but the last answers in plaintext at all.
    let closes = |peer: Peer| {
        let count = std::sync::atomic::AtomicUsize::new(0);
        peer.but(move |line| {
            let order = std::sync::atomic::Ordering::Relaxed;
            let is_third = line == CONNECT && count.fetch_add(1, order) == 2;
            is_third.then_some(Say::Close)
        })
    };
    let hosts = u8::try_from(OUTBOUND_ADDRESSES_PER_TRY_MAX).expect("few");
    let addresses: Vec<_> = (1..=hosts).map(address).collect();
    for &to in &addresses {
        stage.net.peer(to, closes(cut.clone()));
    }
    stage.net.a(FIRST, &addresses);
    stage.net.a(SECOND, &[address(200)]);
    stage.net.peer(address(200), refusing);
    let (record, attempts) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::Deferred);
    assert_eq!(attempts.len(), 3 * OUTBOUND_ADDRESSES_PER_TRY_MAX);
    let dialed = stage.net.dialed();
    assert_eq!(dialed.len(), 3 * OUTBOUND_ADDRESSES_PER_TRY_MAX);
    for three in dialed.chunks(3) {
        assert!(three.iter().all(|&to| to == three[0]), "{dialed:?}");
    }
    stage.stop().await;
}

#[tokio::test]
async fn a_memory_that_cannot_be_read_is_an_empty_one() {
    let (peer, pem) = (Peer::new(MODERN).with(Tls::Old), good(FIRST).1);
    let mut stage = stage_with("unreadable", Held::Free, (peer, pem)).await;
    let store = &stage.scratch.store;
    let dropped = store.tamper(DatabaseName::Queue, "DROP TABLE tls_fallbacks");
    dropped.await.expect("altered");
    let (record, attempts) = deliver(&stage, Held::Free).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let tried = [TlsWay::Offered, TlsWay::Plaintext(BY_FAILURE)];
    assert_eq!(ways(&attempts), tried);
    stage.stop().await;
}

#[tokio::test]
async fn a_connection_in_plaintext_waits_for_no_message_that_would_offer_tls() {
    let peer = shaking(FIRST, Shake::Cut, Shake::Cut);
    let mut stage = stage_with("idle", Held::Free, peer).await;
    for _ in 0..2 {
        let (_, attempts) = deliver(&stage, Held::Free).await;
        assert_eq!(attempts.len(), 3);
    }
    // One whose server is remembered is used again.
    remember(&stage, FIRST, TlsFallback::Plaintext).await;
    for _ in 0..2 {
        let (_, attempts) = deliver(&stage, Held::Free).await;
        assert_eq!(ways(&attempts), [TlsWay::Plaintext(BY_MEMORY)]);
    }
    stage.stop().await;
    assert!(stage.net.dialed().len() <= 7, "{:?}", stage.net.dialed());
}

/// Every policy with every pair of handshakes and everything a server may be
/// remembered by: what the server hears is in plaintext only where the policy
/// allows it, and no way comes twice.
#[tokio::test]
async fn mail_goes_in_plaintext_only_where_the_choice_allowed_it() {
    let memories = [
        None,
        Some(TlsFallback::Classical),
        Some(TlsFallback::Plaintext),
    ];
    let pairs: Vec<(Shake, Shake)> = Shake::ALL
        .iter()
        .flat_map(|&long| Shake::ALL.map(|short| (long, short)))
        .collect();
    for held in Held::ALL {
        for known in memories {
            let mut stage = Stage::start("crossed").await;
            let mut trusted = Vec::new();
            for (host, &(long, short)) in (1..).zip(&pairs) {
                let (domain, server) = (format!("d{host}.example"), format!("mx.d{host}.example"));
                let (peer, pem) = shaking(&server, long, short);
                stage.net.mx(&domain, &[(1, &server)]);
                stage.net.a(&server, &[address(host)]);
                stage.net.peer(address(host), peer);
                held.hold(&stage.net, &domain, &server, &pem);
                trusted.push(pem);
                if let Some(way) = known {
                    remember(&stage, &server, way).await;
                }
            }
            stage.net.trust(Some(authorities(&trusted).await));
            // One after the other: a handshake nobody answers moves the time of all.
            for (host, &(long, short)) in (1..).zip(&pairs) {
                let case = format!("{held:?} {known:?} {long:?} {short:?}");
                let to = format!("user01@d{host}.example");
                let number = send(&stage, held, &[&to]).await;
                let record = stage.tried(number).await;
                let heard = stage.net.heard();
                let heard: Vec<_> = heard
                    .iter()
                    .filter(|heard| heard.address == Some(address(host)))
                    .collect();
                let over_tls: Vec<_> = heard.iter().filter_map(|heard| heard.was_long).collect();
                assert!(heard.len() <= 3 && over_tls.len() <= 2, "{case}");
                assert!(over_tls.len() < 2 || over_tls[0] != over_tls[1], "{case}");

                let works = |was_long: &bool| match was_long {
                    true => long == Shake::Works,
                    false => short == Shake::Works,
                };
                let is_plain = heard.iter().any(|heard| is_mail_in_plaintext(heard));
                if is_plain {
                    assert!(held.allows_plaintext(), "{case}");
                    assert!(!over_tls.iter().any(works), "{case}");
                    // Only what is remembered spares it the handshakes.
                    let by_memory = known == Some(TlsFallback::Plaintext);
                    assert_eq!(over_tls.is_empty(), by_memory, "{case}");
                }
                let is_delivered = record.status == DeliveryStatus::Delivered;
                let is_over_tls = over_tls.iter().any(works);
                assert_eq!(is_delivered, is_plain || is_over_tls, "{case}");
                // Where it may go in plaintext nothing of this keeps it back.
                assert!(is_delivered || !held.allows_plaintext(), "{case}");
                if !is_delivered {
                    assert!(waits_for(&record, held.cause()), "{case}: {record:?}");
                }
            }
            stage.stop().await;
        }
    }
}

#[tokio::test]
async fn a_message_that_was_put_off_goes_by_the_same_rules_the_next_time() {
    let (peer, pem) = (Peer::new(MODERN).with(Tls::Old), good(FIRST).1);
    let mut stage = stage_with("later", Held::Required, (peer, pem)).await;
    let number = send(&stage, Held::Required, TO).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::TlsFailed), "{record:?}");
    remember(&stage, FIRST, TlsFallback::Plaintext).await;
    stage.elapse(outbound_retry_pause(1));
    let attempts = stage.addresses(number, 2).await;
    assert_eq!(ways(&attempts), [TlsWay::Offered; 2]);
    assert!(
        attempts
            .iter()
            .all(|one| one.detail.policy == AppliedPolicy::None)
    );
    stage.stop().await;
    assert!(!stage.net.heard().iter().any(is_mail_in_plaintext));
}
