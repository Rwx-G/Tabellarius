//! The delivery under the MTA-STS policies of the domains (story 5.6b), to the
//! servers of a network in memory.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
#[path = "peers/policies.rs"]
mod held;
mod logs;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use held::{
    DOMAIN, FIRST, MODERN, SECOND, TEXT, TO, answer, assert_nothing_was_sent, authorities, good,
    kind, servers, waits_for,
};
use peers::{
    Gate, MAIL_HOST, Net, Peer, Say, Stage, Tls, address, message, name, none_found, not_had,
    policy, registry, reply, shows, works,
};
use rcgen::{CertificateParams, DnType, date_time_ymd};
use tabellarius_dns::{
    Absence, Answer as InDns, Dns, Found as Records, Settings, TrustAnchor, Undecided,
};
use tabellarius_fetch::{FailureKind, Fetcher, Found, KeepError, KeptPolicies, Policies};
use tabellarius_queue::{
    Answer, AppliedPolicy, DeliveryStatus, OwnCause, PolicyMode, Protection, TlsFailureKind,
    TlsRequirement,
};
use tabellarius_smtp::outbound::KeptInQueue;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{JOURNAL_COMMIT_INTERVAL, Store};
use tabellarius_tls::{ClientTls, PolicyText};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::limits::{
    OUTBOUND_CONNECTIONS_PER_HOST_MAX, OUTBOUND_DOMAIN_PAUSE, OUTBOUND_MESSAGES_PER_CONNECTION_MAX,
    OUTBOUND_POLICY_WAITS_MAX, OUTBOUND_SERVERS_LEFT_PER_TRY_MAX, OUTBOUND_SERVERS_PER_TRY_MAX,
    OUTBOUND_TRANSACTIONS_MAX, OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX, outbound_retry_pause,
};
use tabellarius_types::mta_sts::MtaStsMode;
use tabellarius_types::{Clock, SystemClock};

/// Every way a server named [`FIRST`] can fail a policy, with its name, what is
/// recorded of it, and the certificates the system trusts.
fn faults() -> Vec<(&'static str, Peer, TlsFailureKind, Vec<String>)> {
    let modern = || Peer::new(MODERN);
    let showing = |host, change: fn(&mut CertificateParams)| {
        let (tls, pem) = shows(host, change);
        (modern().with(tls), pem)
    };
    let (other_name, other_pem) = showing("other.example.net", |_| ());
    let (expired, expired_pem) = showing(FIRST, |params| {
        params.not_after = date_time_ymd(2010, 1, 1);
    });
    let (stranger, _) = showing(FIRST, |params| {
        params
            .distinguished_name
            .push(DnType::CommonName, "a stranger");
    });
    let no_extensions = modern().but(|line| match line {
        line if line.starts_with("EHLO") => reply("502 5.5.1 what"),
        _ => None,
    });
    let refusing = modern().with(works()).but(|line| match line {
        "STARTTLS" => reply("454 4.7.0 not now"),
        _ => None,
    });
    let no_tls = TlsFailureKind::StartTlsNotSupported;
    vec![
        ("no STARTTLS", modern(), no_tls, vec![]),
        ("HELO alone", no_extensions, no_tls, vec![]),
        ("a 454", refusing, no_tls, vec![]),
        (
            "an old TLS",
            modern().with(Tls::Old),
            TlsFailureKind::ValidationFailure,
            vec![],
        ),
        (
            "another name",
            other_name,
            TlsFailureKind::CertificateHostMismatch,
            vec![other_pem],
        ),
        (
            "expired",
            expired,
            TlsFailureKind::CertificateExpired,
            vec![expired_pem],
        ),
        (
            "an unknown authority",
            stranger,
            TlsFailureKind::CertificateNotTrusted,
            vec![],
        ),
    ]
}

fn held_to(mode: PolicyMode) -> AppliedPolicy {
    AppliedPolicy::MtaSts {
        domain: DOMAIN.to_owned(),
        id: "1".to_owned(),
        mode,
    }
}

#[tokio::test]
async fn a_server_that_fails_an_enforced_policy_gets_nothing_and_the_next_gets_the_mail() {
    for (fault, peer, recorded, mut trusted) in faults() {
        let mut stage = Stage::start("sts-next").await;
        let (second, pem) = good(SECOND);
        trusted.push(pem);
        stage.net.trust(Some(authorities(&trusted).await));
        servers(&stage.net, vec![(FIRST, peer), (SECOND, second)]);
        stage
            .net
            .policy(DOMAIN, MtaStsMode::Enforce, &[FIRST, SECOND]);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::Delivered, "{fault}");
        let attempts = stage.addresses(number, 2).await;
        let kinds: Vec<_> = attempts
            .iter()
            .map(|attempt| kind(&attempt.detail))
            .collect();
        assert_eq!(kinds, [Some(recorded), None], "{fault}");
        for attempt in &attempts {
            assert_eq!(attempt.detail.policy, held_to(PolicyMode::Enforce));
        }
        assert!(matches!(
            attempts[1].detail.protection,
            Protection::Tls { .. }
        ));
        stage.stop().await;
        let heard = stage.net.heard();
        assert_eq!(heard.len(), 2);
        assert_eq!((heard[0].count("MAIL"), heard[0].bodies.len()), (0, 0));
        assert_eq!((heard[1].is_over_tls, heard[1].bodies.len()), (true, 1));
    }
}

#[tokio::test]
async fn mail_waits_for_as_long_as_every_server_fails_an_enforced_policy() {
    for (fault, peer, recorded, mut trusted) in faults() {
        let mut stage = Stage::start("sts-waits").await;
        trusted.push(good(FIRST).1);
        stage.net.trust(Some(authorities(&trusted).await));
        servers(&stage.net, vec![(FIRST, peer)]);
        stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        assert!(
            waits_for(&record, OwnCause::MtaStsUnmet),
            "{fault}: {record:?}"
        );
        let attempts = stage.addresses(number, 1).await;
        assert_eq!(kind(&attempts[0].detail), Some(recorded), "{fault}");
        assert_nothing_was_sent(&stage.net, fault);
        // Nothing but its time ends it.
        let record = stage.outlive(number).await;
        assert_eq!(record.status, DeliveryStatus::Expired, "{fault}");
        stage.stop().await;
        assert_nothing_was_sent(&stage.net, fault);
    }
}

#[tokio::test]
async fn a_policy_that_is_tested_changes_nothing_and_has_what_fails_recorded() {
    for with_others in [false, true] {
        for (fault, peer, recorded, trusted) in faults() {
            let mut outcomes = Vec::new();
            for is_tested in [false, true] {
                let mut stage = Stage::start("sts-testing").await;
                let (second, pem) = good(SECOND);
                let trusted = [trusted.as_slice(), &[pem]].concat();
                stage.net.trust(Some(authorities(&trusted).await));
                let mut peers = vec![(FIRST, peer.clone())];
                if with_others {
                    peers.push((SECOND, second));
                }
                servers(&stage.net, peers);
                if is_tested {
                    let hosts = [FIRST, SECOND];
                    stage.net.policy(DOMAIN, MtaStsMode::Testing, &hosts);
                }
                let number = stage.send(TO, TEXT).await;
                let record = stage.tried(number).await;
                let attempts = stage.addresses(number, 1).await;
                if is_tested {
                    let first = &attempts[0].detail;
                    assert_eq!(first.policy, held_to(PolicyMode::Testing));
                    assert_eq!(kind(first), Some(recorded), "{fault}");
                }
                stage.stop().await;
                let heard = stage.net.heard().into_iter();
                let heard = heard.map(|one| (one.address, one.is_over_tls, one.bodies));
                let protections = attempts.into_iter().map(|one| one.detail.protection);
                outcomes.push((
                    record.status,
                    answer(&record),
                    heard.collect::<Vec<_>>(),
                    protections.collect::<Vec<_>>(),
                ));
            }
            assert_eq!(outcomes[0], outcomes[1], "{fault}");
        }
    }
}

#[tokio::test]
async fn a_server_the_policy_does_not_name_is_left_without_a_connection() {
    let mut stage = Stage::start("sts-unnamed").await;
    let (second, pem) = good(SECOND);
    stage.net.trust(Some(authorities(&[pem]).await));
    servers(&stage.net, vec![(FIRST, good(FIRST).0), (SECOND, second)]);
    stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[SECOND]);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let attempts = stage.addresses(number, 2).await;
    let left = &attempts[0].detail;
    assert_eq!(
        (left.mx.as_str(), left.address, left.source),
        (FIRST, None, None)
    );
    assert_eq!(left.protection, Protection::Undecided);
    assert_eq!(kind(left), Some(TlsFailureKind::ValidationFailure));
    assert_eq!(attempts[1].detail.address, Some(address(2)));
    assert_eq!(stage.net.dialed(), [address(2)]);

    // None of them.
    stage
        .net
        .policy(DOMAIN, MtaStsMode::Enforce, &["mx.example.org"]);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}");
    assert_eq!(stage.addresses(number, 2).await.len(), 2);
    assert_eq!(stage.net.dialed(), [address(2)]);

    // Where it is tested, the mail goes there.
    stage
        .net
        .policy(DOMAIN, MtaStsMode::Testing, &["mx.example.org"]);
    let number = stage.send(TO, TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let attempts = stage.addresses(number, 1).await;
    let detail = &attempts[0].detail;
    assert_eq!(kind(detail), Some(TlsFailureKind::ValidationFailure));
    assert_eq!(detail.address, Some(address(1)));
    stage.stop().await;
}

#[tokio::test]
async fn servers_that_are_left_take_no_place_of_those_the_policy_names() {
    let mut stage = Stage::start("sts-places").await;
    let count = OUTBOUND_SERVERS_PER_TRY_MAX + 3;
    let others: Vec<String> = (0..count)
        .map(|other| format!("mx{other}.example.org"))
        .collect();
    let (peer, pem) = good(FIRST);
    stage.net.trust(Some(authorities(&[pem]).await));
    let mut peers: Vec<(&str, Peer)> = others
        .iter()
        .map(|other| (other.as_str(), Peer::new(MODERN)))
        .collect();
    peers.push((FIRST, peer));
    servers(&stage.net, peers);
    stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
    let number = stage.send(TO, TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    assert_eq!(stage.net.dialed().len(), 1);
    let rows = OUTBOUND_SERVERS_LEFT_PER_TRY_MAX + 1;
    assert_eq!(stage.addresses(number, rows).await.len(), rows);
    stage.stop().await;
}

#[tokio::test]
async fn a_server_after_ourselves_gets_nothing_though_the_policy_names_it_alone() {
    let mut stage = Stage::start("sts-ourselves").await;
    let others: Vec<String> = (0..OUTBOUND_SERVERS_LEFT_PER_TRY_MAX)
        .map(|other| format!("mx{other}.example.org"))
        .collect();
    let (peer, pem) = good(FIRST);
    stage.net.trust(Some(authorities(&[pem]).await));
    let others = others.iter().map(String::as_str);
    let mut peers: Vec<(&str, Peer)> = others
        .chain([MAIL_HOST])
        .map(|other| (other, Peer::new(MODERN)))
        .collect();
    peers.push((FIRST, peer));
    servers(&stage.net, peers);
    stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}");
    assert!(stage.net.dialed().is_empty());
    stage.stop().await;
}

type SetUp = fn(&Net);

/// What whoever forges the answers of the DNS may say of [`DOMAIN`], so that
/// its mail goes nowhere.
fn forgeries() -> [(&'static str, SetUp); 7] {
    [
        ("takes no mail", |net| net.mx(DOMAIN, &[(0, ".")])),
        ("is not there", |net| {
            let absent = Records::Absent(Absence::Name);
            net.mail(DOMAIN, InDns::Insecure(absent));
        }),
        ("this server alone", |net| net.mx(DOMAIN, &[(1, MAIL_HOST)])),
        ("this server first", |net| {
            net.mx(DOMAIN, &[(1, MAIL_HOST), (2, FIRST)]);
        }),
        ("an address of ours", |net| net.own(address(1))),
        ("no address", |net| net.a(FIRST, &[])),
        ("an address inside", |net| {
            net.a(FIRST, &["10.0.0.5".parse().expect("an address")]);
        }),
    ]
}

#[tokio::test]
async fn what_the_dns_says_ends_no_mail_that_a_policy_binds() {
    let policies: [(&str, bool, SetUp); 4] = [
        ("none", false, |_| ()),
        ("testing", false, |net| {
            net.policy(DOMAIN, MtaStsMode::Testing, &[FIRST]);
        }),
        ("enforce", true, |net| {
            net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
        }),
        ("unknown", true, |net| net.unreadable(DOMAIN)),
    ];
    for (forged, forge) in forgeries() {
        for (policy, is_bound, set_up) in policies {
            let case = format!("{forged}, {policy}");
            let mut stage = Stage::start("sts-forged").await;
            let (peer, pem) = good(FIRST);
            stage.net.trust(Some(authorities(&[pem]).await));
            servers(&stage.net, vec![(FIRST, peer)]);
            forge(&stage.net);
            set_up(&stage.net);
            let number = stage.send(TO, TEXT).await;
            let record = stage.tried(number).await;
            if is_bound {
                assert_eq!(record.status, DeliveryStatus::Deferred, "{case}");
                let record = stage.outlive(number).await;
                assert_eq!(record.status, DeliveryStatus::Expired, "{case}");
            } else {
                assert_eq!(record.status, DeliveryStatus::BouncedSync, "{case}");
            }
            stage.stop().await;
            assert!(stage.net.dialed().is_empty(), "{case}");
        }
    }
}

#[tokio::test]
async fn what_a_server_says_as_the_policy_asks_is_final() {
    let (tls, pem) = shows(FIRST, |_| ());
    let trusted = authorities(&[pem]).await;
    let refuses = Peer::new(MODERN).with(tls.clone()).but(|line| match line {
        line if line.starts_with("RCPT") => reply("550 5.1.1 nobody"),
        _ => None,
    });
    // It takes nothing but ASCII.
    let lacks = Peer::new(&[]).with(tls);
    for (peer, to) in [
        (refuses, "user01@example.net"),
        (lacks, "us\u{e9}r@example.net"),
    ] {
        let mut stage = Stage::start("sts-final").await;
        stage.net.trust(Some(trusted.clone()));
        servers(&stage.net, vec![(FIRST, peer.clone())]);
        stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
        let number = stage.send(&[to], TEXT).await;
        let record = stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::BouncedSync, "{record:?}");
        stage.stop().await;

        // Another one would have taken it, if the DNS told the truth.
        let mut stage = Stage::start("sts-not-final").await;
        stage.net.trust(Some(trusted.clone()));
        servers(&stage.net, vec![(FIRST, peer), (SECOND, good(SECOND).0)]);
        stage.net.a(SECOND, &[]);
        let hosts = [FIRST, SECOND];
        stage.net.policy(DOMAIN, MtaStsMode::Enforce, &hosts);
        let number = stage.send(&[to], TEXT).await;
        let is_final = to == TO[0];
        let expected = match is_final {
            true => DeliveryStatus::BouncedSync,
            false => DeliveryStatus::Deferred,
        };
        assert_eq!(stage.tried(number).await.status, expected);
        stage.stop().await;
    }
}

#[tokio::test]
async fn domains_whose_policy_does_not_come_leave_room_to_the_others() {
    let mut stage = Stage::start("sts-slow").await;
    let mut slow = Vec::new();
    for number in 0..OUTBOUND_TRANSACTIONS_MAX {
        let domain = format!("slow{number}.example");
        stage.net.silent_policy(&domain);
        stage.net.domain(&domain, 1, Peer::new(MODERN));
        slow.push((
            stage.send(&[&format!("user01@{domain}")], TEXT).await,
            domain,
        ));
    }
    servers(&stage.net, vec![(SECOND, Peer::new(MODERN))]);
    let number = stage.send(TO, TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    for (number, _) in &slow {
        let record = stage.record(*number).await;
        assert_eq!(record.status, DeliveryStatus::Queued, "no try is counted");
    }
    // Those that wait go on once it comes, and the others when they are
    // claimed again. On a slow machine some have not been given back yet.
    for (_, domain) in &slow {
        stage.net.found(domain, none_found());
    }
    for count in [OUTBOUND_POLICY_WAITS_MAX, slow.len()] {
        let delivered = async {
            loop {
                let mut delivered = 0;
                for (number, _) in &slow {
                    let status = stage.record(*number).await.status;
                    delivered += usize::from(status == DeliveryStatus::Delivered);
                }
                if delivered >= count {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let delivered = tokio::time::timeout(Duration::from_secs(60), delivered).await;
        delivered.expect("in time");
        stage.elapse(OUTBOUND_DOMAIN_PAUSE);
    }
    stage.stop().await;
}

#[tokio::test]
async fn a_server_that_is_left_is_counted_once_its_row_is_written() {
    let mut stage = Stage::start("sts-counted").await;
    let (peer, pem) = good(SECOND);
    stage.net.trust(Some(authorities(&[pem]).await));
    let is_open = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&is_open);
    let gate = Gate::new(move || gate.load(Ordering::Relaxed));
    let held = peer.but(move |line| match line {
        peers::CONNECT => Some(Say::Once(gate.clone(), "220 mx ESMTP".to_owned())),
        _ => None,
    });
    servers(&stage.net, vec![(FIRST, good(FIRST).0), (SECOND, held)]);
    stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[SECOND]);
    // Every connection there may be to the second one.
    let domains = OUTBOUND_CONNECTIONS_PER_HOST_MAX / OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX;
    for number in 0..OUTBOUND_CONNECTIONS_PER_HOST_MAX {
        let domain = format!("d{}.example", number % domains);
        stage.net.mx(&domain, &[(1, SECOND)]);
        stage.send(&[&format!("user01@{domain}")], TEXT).await;
    }
    while stage.net.dialed().len() < OUTBOUND_CONNECTIONS_PER_HOST_MAX {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let number = stage.send(TO, TEXT).await;
    // The message goes back to the queue.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(stage.record(number).await.status, DeliveryStatus::Queued);
    assert_eq!(stage.counts.of("Judged"), 0);
    is_open.store(true, Ordering::Relaxed);
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    assert_eq!(stage.addresses(number, 2).await.len(), 2);
    stage.stop().await;
    let judged = OUTBOUND_CONNECTIONS_PER_HOST_MAX + 2;
    assert_eq!(stage.counts.of("Judged"), judged);
}

#[tokio::test]
async fn what_is_wrong_with_a_certificate_is_recorded_though_the_session_fails_after_it() {
    let mut stage = Stage::start("sts-after").await;
    let (tls, pem) = shows("other.example.net", |_| ());
    stage.net.trust(Some(authorities(&[pem]).await));
    let hellos = AtomicUsize::new(0);
    let peer = Peer::new(MODERN).with(tls).but(move |line| {
        let is_second = line.starts_with("EHLO") && hellos.fetch_add(1, Ordering::Relaxed) == 1;
        is_second.then(|| Say::Reply("421 4.3.2 not now".to_owned()))
    });
    servers(&stage.net, vec![(FIRST, peer)]);
    stage.net.policy(DOMAIN, MtaStsMode::Testing, &[FIRST]);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(matches!(answer(&record), Answer::Reply(reply) if reply.code == 421));
    let detail = stage.addresses(number, 1).await.remove(0).detail;
    assert!(matches!(detail.protection, Protection::Tls { .. }));
    assert_eq!(kind(&detail), Some(TlsFailureKind::CertificateHostMismatch));
    stage.stop().await;
}

#[tokio::test]
async fn mail_waits_without_a_connection_while_its_policy_cannot_be_told() {
    let mut stage = Stage::start("sts-unknown").await;
    let (peer, pem) = good(FIRST);
    let trusted = authorities(&[pem]).await;
    servers(&stage.net, vec![(FIRST, peer)]);
    let untold: [(&str, SetUp); 3] = [
        ("unreadable", |net| net.unreadable(DOMAIN)),
        ("a fault of ours", |net| {
            net.found(DOMAIN, not_had(FailureKind::Local));
        }),
        ("no authorities", |net| {
            net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
            net.trust(None);
        }),
    ];
    for (why, set_up) in untold {
        stage.net.trust(Some(trusted.clone()));
        set_up(&stage.net);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        assert!(
            waits_for(&record, OwnCause::MtaStsUnknown),
            "{why}: {record:?}"
        );
        let attempts = stage.addresses(number, 1).await;
        assert_eq!(
            kind(&attempts[0].detail),
            Some(TlsFailureKind::Local),
            "{why}"
        );
        assert_eq!(attempts[0].detail.address, None, "{why}");
    }
    assert!(stage.net.dialed().is_empty());

    // Nobody asked for the mail to wait here.
    stage.net.policy(DOMAIN, MtaStsMode::Testing, &[FIRST]);
    let number = stage.send(TO, TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let attempts = stage.addresses(number, 1).await;
    assert_eq!(kind(&attempts[0].detail), Some(TlsFailureKind::Local));
    stage.stop().await;
}

#[tokio::test]
async fn a_policy_that_was_not_had_is_recorded_whether_an_earlier_one_holds_or_none() {
    for (failure, recorded) in [
        (FailureKind::Fetch, TlsFailureKind::StsPolicyFetch),
        (FailureKind::Certificate, TlsFailureKind::StsWebpkiInvalid),
        (FailureKind::InvalidPolicy, TlsFailureKind::StsPolicyInvalid),
    ] {
        let mut stage = Stage::start("sts-not-had").await;
        let plain = vec![(FIRST, Peer::new(MODERN))];
        servers(&stage.net, plain);
        stage.net.found(DOMAIN, not_had(failure));
        let number = stage.send(TO, TEXT).await;
        assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
        let detail = stage.addresses(number, 1).await.remove(0).detail;
        assert_eq!(detail.policy, AppliedPolicy::None);
        assert_eq!(detail.failure, None);
        let of_policy = detail.policy_failure.expect("recorded");
        assert_eq!(
            (of_policy.kind, of_policy.reason.as_str()),
            (recorded, "a reason")
        );

        stage.net.trust(Some(authorities(&[good(FIRST).1]).await));
        let earlier = Found {
            policy: Some(policy(MtaStsMode::Enforce, &[FIRST])),
            ..not_had(failure)
        };
        stage.net.found(DOMAIN, earlier);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}");
        let detail = stage.addresses(number, 1).await.remove(0).detail;
        assert_eq!(detail.policy, held_to(PolicyMode::Enforce));
        assert_eq!(
            detail.policy_failure.map(|failure| failure.kind),
            Some(recorded)
        );
        stage.stop().await;
    }
}

#[tokio::test]
async fn mail_that_waits_for_a_policy_leaves_once_the_domain_relaxes_it() {
    let mut stage = Stage::start("sts-relaxed").await;
    servers(&stage.net, vec![(FIRST, Peer::new(MODERN))]);
    stage.net.trust(Some(authorities(&[good(FIRST).1]).await));
    stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}");
    stage.net.policy(DOMAIN, MtaStsMode::None, &[]);
    stage.elapse(outbound_retry_pause(1) * 2);
    let record = stage.once_not(number, DeliveryStatus::Deferred).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let attempts = stage.addresses(number, 2).await;
    assert_eq!(attempts[1].detail.policy, AppliedPolicy::None);
    stage.stop().await;
}

#[tokio::test]
async fn a_connection_serves_a_policy_only_when_it_was_checked_as_it_asks() {
    let mut stage = Stage::start("sts-shared").await;
    let (peer, pem) = good(FIRST);
    stage.net.trust(Some(authorities(&[pem]).await));
    let domains = ["free.example", "one.example", "two.example", "last.example"];
    for domain in domains {
        stage.net.mx(domain, &[(1, FIRST)]);
    }
    stage.net.a(FIRST, &[address(1)]);
    stage.net.peer(address(1), peer);
    for domain in ["one.example", "two.example"] {
        stage.net.policy(domain, MtaStsMode::Enforce, &[FIRST]);
    }
    // How many connections there are after each of them.
    for (domain, connections) in domains.into_iter().zip([1, 2, 2, 2]) {
        // None may go in plaintext, so the check of the certificate alone tells
        // the connections apart.
        let to = format!("user01@{domain}");
        let now = stage.clock.now_unix_ms();
        let required = message(&[&to], TEXT.as_bytes(), TlsRequirement::Required, now);
        let number = stage.queue(required).await;
        let record = stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::Delivered, "{domain}");
        // Its connection waits for the next message by then.
        stage.addresses(number, 1).await;
        assert_eq!(stage.net.heard().len(), connections, "{domain}");
    }
    stage.stop().await;

    // One in plaintext.
    let mut stage = Stage::start("sts-shared-plain").await;
    servers(&stage.net, vec![(FIRST, Peer::new(MODERN))]);
    stage.net.trust(Some(authorities(&[good(FIRST).1]).await));
    let number = stage.send(TO, TEXT).await;
    stage.addresses(number, 1).await;
    stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}");
    stage.stop().await;
    let heard = stage.net.heard();
    let bodies: Vec<_> = heard.iter().map(|one| one.bodies.len()).collect();
    assert_eq!(bodies, [1, 0]);
}

/// What leaves a server of a domain without a connection.
fn leaves_one() -> [(&'static str, SetUp, OwnCause); 2] {
    let unnamed: SetUp = |net| net.policy(DOMAIN, MtaStsMode::Enforce, &[SECOND]);
    let silent: SetUp = |net| {
        let reason = "timed out".to_owned();
        net.dane(FIRST, Err(Undecided::Unavailable { reason }));
        net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST, SECOND]);
    };
    [
        ("not named", unnamed, OwnCause::MtaStsUnmet),
        ("silent DNS", silent, OwnCause::DaneUnknown),
    ]
}

/// Each recipient has a transaction of its own, and the server takes a few over
/// a connection: the next ones are checked as the first one was.
#[tokio::test]
async fn every_transaction_goes_as_the_policy_asks_however_many_connections_it_takes() {
    const MOST: usize = 2;
    for (left, set_up, _) in leaves_one() {
        for is_cap_ours in [false, true] {
            let mut stage = Stage::start("sts-turns").await;
            let (second, pem) = good(SECOND);
            stage.net.trust(Some(authorities(&[pem]).await));
            let taken = AtomicUsize::new(0);
            let second = second.but(move |line| {
                if line.starts_with("EHLO") {
                    taken.store(0, Ordering::Relaxed);
                }
                let is_over = !is_cap_ours
                    && line.starts_with("MAIL")
                    && taken.fetch_add(1, Ordering::Relaxed) >= MOST;
                is_over.then(|| Say::Reply("421 4.7.0 enough".to_owned()))
            });
            servers(&stage.net, vec![(FIRST, good(FIRST).0), (SECOND, second)]);
            set_up(&stage.net);
            let before = match is_cap_ours {
                true => OUTBOUND_MESSAGES_PER_CONNECTION_MAX - MOST,
                false => 0,
            };
            if before > 0 {
                let to: Vec<String> = (0..before)
                    .map(|user| format!("user{user}@example.net"))
                    .collect();
                let to: Vec<&str> = to.iter().map(String::as_str).collect();
                let number = stage.send(&to, TEXT).await;
                // Its connection waits for the next message by then.
                stage.addresses(number, 2).await;
            }
            let to = ["a@example.net", "b@example.net", "c@example.net"];
            let first = stage.send(&to, TEXT).await;
            for number in first..first + 3 {
                let record = stage.tried(number).await;
                assert_eq!(record.status, DeliveryStatus::Delivered, "{left}");
            }
            stage.stop().await;
            assert_eq!(stage.net.dialed(), [address(2); 2], "{left}");
            let heard = stage.net.heard();
            assert!(heard.iter().all(|one| one.is_over_tls), "{left}");
            let bodies: Vec<_> = heard.iter().map(|one| one.bodies.len()).collect();
            assert_eq!(bodies, [before + MOST, 1], "{left}");
        }
    }
}

/// Those the other server never heard of wait for what left the first one, which
/// says more than that there was no turn for them.
#[tokio::test]
async fn a_server_that_is_left_is_what_those_without_a_turn_wait_for() {
    for (left, set_up, cause) in leaves_one() {
        for is_left_first in [true, false] {
            let mut stage = Stage::start("sts-no-turn").await;
            let (second, pem) = good(SECOND);
            stage.net.trust(Some(authorities(&[pem]).await));
            let closes = second.but(|line| line.starts_with("MAIL").then_some(Say::Close));
            let mut peers = vec![(FIRST, good(FIRST).0), (SECOND, closes)];
            if !is_left_first {
                peers.reverse();
            }
            servers(&stage.net, peers);
            set_up(&stage.net);
            let first = stage.send(&["a@example.net", "b@example.net"], TEXT).await;
            let record = stage.tried(first + 1).await;
            assert!(
                waits_for(&record, cause),
                "{left}, {is_left_first}: {record:?}"
            );
            stage.stop().await;
            assert_eq!(stage.net.dialed().len(), 1, "{left}");
            let heard = stage.net.heard();
            assert!(heard[0].bodies.is_empty() && heard[0].is_over_tls, "{left}");
        }
    }
}

#[tokio::test]
async fn a_policy_that_is_not_kept_holds_and_is_logged_without_the_domain() {
    let (lines, _guards) = logs::Lines::capture();
    let mut stage = Stage::start("sts-not-kept").await;
    servers(&stage.net, vec![(FIRST, Peer::new(MODERN))]);
    stage.net.trust(Some(authorities(&[good(FIRST).1]).await));
    let found = Found {
        policy: Some(policy(MtaStsMode::Enforce, &[FIRST])),
        not_kept: Some(KeepError::new("no room")),
        unread: Some(KeepError::new("a torn row")),
        ..none_found()
    };
    stage.net.found(DOMAIN, found);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}");
    assert_eq!(stage.counts.of("PolicyNotKept"), 1);
    stage.net.unreadable(DOMAIN);
    let number = stage.send(TO, TEXT).await;
    stage.tried(number).await;
    stage.stop().await;
    let logged = lines.take();
    for expected in ["no room", "a torn row", "damaged"] {
        assert!(logged.contains(expected), "{expected}: {logged}");
    }
    for hidden in ["example", "user01", "192.0.2"] {
        assert!(!logged.contains(hidden), "{hidden}: {logged}");
    }
}

/// The directory of the store of the child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_KEPT_POLICY_CHILD";
const KEPT: &str = "the policy is kept";

async fn open(root: &Path) -> Arc<Store> {
    let keys = test_master_keys(&root.join("credentials")).expect("test keys");
    let (data, clock) = (root.join("data"), Arc::new(SystemClock));
    let store = Store::open(data, keys, Arc::new(registry()), clock);
    Arc::new(store.await.expect("opened"))
}

/// Not a test on its own: the process that keeps a policy and is killed.
#[tokio::test]
async fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let store = open(&root).await;
    let kept = KeptInQueue::new(Arc::clone(&store), Arc::default());
    let policy = policy(MtaStsMode::Enforce, &[FIRST]);
    let written = kept.write(&name(DOMAIN), &policy).await;
    written.expect("kept");
    tokio::time::sleep(JOURNAL_COMMIT_INTERVAL).await;
    store.commit_due_journals().await.expect("committed");
    println!("{KEPT}");
    std::future::pending::<()>().await;
}

#[tokio::test]
async fn a_policy_holds_after_a_kill_while_its_host_and_the_dns_are_down() {
    let root = format!("tabellarius-smtp-kept-policy-{}", std::process::id());
    let root = std::env::temp_dir().join(root);
    std::fs::create_dir_all(root.join("data")).expect("created");
    let mut child = Command::new(std::env::current_exe().expect("this binary"))
        .args(["--exact", "child_process", "--nocapture"])
        .env(CHILD, &root)
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut lines = BufReader::new(child.stdout.take().expect("piped")).lines();
    assert!(lines.any(|line| line.expect("read").contains(KEPT)));
    child.kill().expect("killed");
    child.wait().expect("ended");

    let clock = || Arc::new(SystemClock) as Arc<dyn Clock>;
    let dns = Arc::new(Dns::new(Settings {
        resolv_conf: "/nonexistent/resolv.conf".into(),
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: clock(),
        cache_usage: Box::new(|_| ()),
    }));
    let store = open(&root).await;
    let kept = Arc::new(KeptInQueue::new(Arc::clone(&store), Arc::default()));
    let tls = ClientTls::new(Arc::new(PolicyText::default), clock());
    let fetcher = Fetcher::new(Arc::clone(&dns), tls);
    let policies = Policies::new(dns, fetcher, kept, clock());
    let found = policies.of(&name(DOMAIN)).await.expect("read");

    let mut stage = Stage::start("sts-killed").await;
    servers(&stage.net, vec![(FIRST, Peer::new(MODERN))]);
    stage.net.trust(Some(authorities(&[good(FIRST).1]).await));
    stage.net.found(DOMAIN, (*found).clone());
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}");
    stage.stop().await;
    drop((policies, store));
    // The store closes in the background.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = std::fs::remove_dir_all(&root);
}
