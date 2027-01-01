//! The delivery to servers that have TLSA records (story 5.7b), over a network in
//! memory.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
#[path = "peers/policies.rs"]
mod held;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::time::Duration;

use held::{
    DOMAIN, FIRST, MODERN, SECOND, TEXT, TO, answer, assert_nothing_was_sent, authorities, good,
    in_order, kind, servers, waits_for,
};
use peers::{
    CONNECT, MAIL_HOST, Net, Peer, Stage, Tls, address, der, name, reply, shows, shows_chain, works,
};
use tabellarius_crypto::sha256;
use tabellarius_dns::rdata::TLSA;
use tabellarius_dns::{Absence, Answer as InDns, Dane, Found, TlsaRecords, Undecided};
use tabellarius_queue::{
    Answer, AppliedPolicy, DeliveryStatus, OwnCause, PolicyMode, Protection, TlsFailureKind,
    TlsRequirement,
};
use tabellarius_smtp::outbound::Route;
use tabellarius_types::limits::{
    OUTBOUND_DOMAIN_PAUSE, OUTBOUND_POLICY_WAITS_MAX, OUTBOUND_SERVERS_LEFT_PER_TRY_MAX,
    OUTBOUND_SERVERS_PER_TRY_MAX,
};
use tabellarius_types::mta_sts::MtaStsMode;

/// What a test says of its network.
type SetUp = fn(&Net);

/// The end of the aliases of [`DOMAIN`], in the tests that have one.
const END: &str = "end.example.org";

/// A record of `usage` for the digest of the certificate `der`.
fn record(usage: u8, der: &[u8]) -> TLSA {
    TLSA::new(usage.into(), 0.into(), 1.into(), sha256(der).to_vec())
}

/// Gives `host` these records.
fn tlsa(net: &Net, host: &str, records: Vec<TLSA>) {
    let base = host.to_owned();
    net.dane(host, Ok(Dane::Applies(TlsaRecords { base, records })));
}

/// The policy that is recorded of `records` at `host`.
fn held_to(host: &str, records: &[TLSA]) -> AppliedPolicy {
    AppliedPolicy::dane(host, records.iter().map(ToString::to_string))
}

/// Has DNSSEC prove that [`DOMAIN`] has these servers, in this order.
fn secure_servers(net: &Net, peers: Vec<(&str, Peer)>) {
    let order = in_order(&peers);
    servers(net, peers);
    net.secure_mx(DOMAIN, &order);
}

/// A server that shows a certificate, and the record that vouches for it. No
/// authority the system trusts does.
fn vouched(host: &str) -> (Peer, TLSA) {
    let (peer, pem) = good(host);
    (peer, record(3, &der(&pem)))
}

/// Records none of which can be used.
fn unusable() -> Vec<TLSA> {
    vec![TLSA::new(1.into(), 1.into(), 1.into(), vec![7; 32])]
}

/// The ways a server with this record can fail it, with what is recorded.
fn faults() -> Vec<(&'static str, Peer, TlsFailureKind)> {
    let modern = || Peer::new(MODERN);
    let no_extensions = modern().but(|line| match line {
        line if line.starts_with("EHLO") => reply("502 5.5.1 what"),
        _ => None,
    });
    let refusing = modern().with(works()).but(|line| match line {
        "STARTTLS" => reply("454 4.7.0 not now"),
        _ => None,
    });
    let no_tls = TlsFailureKind::StartTlsNotSupported;
    let old = modern().with(Tls::Old);
    vec![
        ("no STARTTLS", modern(), no_tls),
        ("HELO alone", no_extensions, no_tls),
        ("a 454", refusing, no_tls),
        ("an old TLS", old, TlsFailureKind::ValidationFailure),
        (
            "another certificate",
            good(FIRST).0,
            TlsFailureKind::CertificateNotTrusted,
        ),
    ]
}

#[test]
fn the_certificates_of_the_tests_are_read_back() {
    // `TLSA 3 0 0` is taken only for what rustls reads as a certificate.
    for host in [FIRST, SECOND, MAIL_HOST] {
        let whole = TLSA::new(3.into(), 0.into(), 0.into(), der(&good(host).1));
        let records = TlsaRecords {
            base: host.to_owned(),
            records: vec![whole],
        };
        assert!(tabellarius_tls::UsableRecords::of(&records).is_some());
    }
}

#[tokio::test]
async fn a_certificate_a_record_vouches_for_is_all_it_takes() {
    let mut stage = Stage::start("dane-match").await;
    let (peer, record) = vouched("whatever.example.org");
    secure_servers(&stage.net, vec![(FIRST, peer)]);
    tlsa(&stage.net, FIRST, vec![record.clone()]);
    // It would not let the mail go anywhere.
    let elsewhere = ["mx.example.org"];
    stage.net.policy(DOMAIN, MtaStsMode::Enforce, &elsewhere);
    let number = stage.send(TO, TEXT).await;
    assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
    let detail = stage.addresses(number, 1).await.remove(0).detail;
    assert_eq!(detail.policy, held_to(FIRST, std::slice::from_ref(&record)));
    let AppliedPolicy::Dane { base, records } = &detail.policy else {
        panic!("{:?}", detail.policy);
    };
    assert_eq!((base.as_str(), records.len()), (FIRST, 1));
    assert!(records[0].starts_with("3 0 1 "), "{records:?}");
    assert_eq!((detail.failure, detail.policy_failure), (None, None));
    assert!(matches!(detail.protection, Protection::Tls { .. }));
    assert_eq!(stage.net.asked(DOMAIN), 0, "the policy of the domain");
    stage.stop().await;
}

#[tokio::test]
async fn a_server_that_fails_its_records_gets_nothing_and_the_next_gets_the_mail() {
    for (fault, peer, recorded) in faults() {
        let mut stage = Stage::start("dane-next").await;
        // Every authority vouches for it, and the policy names it.
        let (_, pem) = good(FIRST);
        stage.net.trust(Some(authorities(&[pem]).await));
        let plain = Peer::new(MODERN).with(works());
        secure_servers(&stage.net, vec![(FIRST, peer), (SECOND, plain)]);
        let (_, record) = vouched(FIRST);
        tlsa(&stage.net, FIRST, vec![record.clone()]);
        let number = stage.send(TO, TEXT).await;
        let status = stage.tried(number).await.status;
        assert_eq!(status, DeliveryStatus::Delivered, "{fault}");
        let attempts = stage.addresses(number, 2).await;
        let (first, second) = (&attempts[0].detail, &attempts[1].detail);
        assert_eq!(kind(first), Some(recorded), "{fault}");
        assert_eq!(first.policy, held_to(FIRST, &[record]), "{fault}");
        // It has none, and no policy.
        assert_eq!(second.policy, AppliedPolicy::None);
        stage.stop().await;
        let heard = stage.net.heard();
        assert_eq!((heard[0].count("MAIL"), heard[0].bodies.len()), (0, 0));
        assert_eq!(heard[1].bodies.len(), 1, "{fault}");
    }
}

#[tokio::test]
async fn nothing_makes_up_for_a_record_that_does_not_match() {
    for is_secure in [true, false] {
        for (fault, peer, recorded) in faults() {
            let mut stage = Stage::start("dane-waits").await;
            // Each authority is trusted, and the policy names the server.
            let (right, pem) = good(FIRST);
            let peer = match recorded {
                TlsFailureKind::CertificateNotTrusted => right,
                _ => peer,
            };
            stage.net.trust(Some(authorities(&[pem]).await));
            servers(&stage.net, vec![(FIRST, peer)]);
            if is_secure {
                stage.net.secure_mx(DOMAIN, &[(1, FIRST)]);
            }
            tlsa(&stage.net, FIRST, vec![vouched(FIRST).1]);
            stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
            let number = stage.send(TO, TEXT).await;
            let record = stage.tried(number).await;
            assert!(waits_for(&record, OwnCause::DaneUnmet), "{fault}");
            let attempts = stage.addresses(number, 1).await;
            assert_eq!(kind(&attempts[0].detail), Some(recorded), "{fault}");
            // Nothing but its time ends it.
            let record = stage.outlive(number).await;
            assert_eq!(record.status, DeliveryStatus::Expired, "{fault}");
            stage.stop().await;
            assert_nothing_was_sent(&stage.net, fault);
        }
    }
}

#[tokio::test]
async fn a_server_whose_records_cannot_be_told_is_not_connected_to() {
    for undecided in [
        Undecided::Bogus,
        Undecided::Unavailable {
            reason: "timed out".to_owned(),
        },
    ] {
        let mut stage = Stage::start("dane-untold").await;
        let (peer, pem) = good(FIRST);
        stage.net.trust(Some(authorities(&[pem]).await));
        secure_servers(&stage.net, vec![(FIRST, peer)]);
        stage.net.dane(FIRST, Err(undecided.clone()));
        stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        assert!(waits_for(&record, OwnCause::DaneUnknown), "{undecided}");
        let detail = stage.addresses(number, 1).await.remove(0).detail;
        assert_eq!(kind(&detail), Some(TlsFailureKind::DnssecInvalid));
        assert_eq!(
            (&detail.policy, detail.address),
            (&held_to(FIRST, &[]), None)
        );
        assert_eq!(stage.net.asked(DOMAIN), 0);
        let record = stage.outlive(number).await;
        assert_eq!(record.status, DeliveryStatus::Expired);
        stage.stop().await;
        assert!(stage.net.dialed().is_empty());

        // The next one gets the mail.
        let mut stage = Stage::start("dane-untold-next").await;
        let peers = vec![(FIRST, good(FIRST).0), (SECOND, good(SECOND).0)];
        secure_servers(&stage.net, peers);
        stage.net.dane(FIRST, Err(undecided));
        let number = stage.send(TO, TEXT).await;
        assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
        stage.stop().await;
        assert_eq!(stage.net.dialed(), [address(2)]);
    }
}

#[tokio::test]
async fn servers_past_a_number_are_left_without_a_row() {
    let mut stage = Stage::start("dane-untold-all").await;
    let hosts: Vec<String> = (1..=OUTBOUND_SERVERS_PER_TRY_MAX)
        .map(|number| format!("mx{number}.example.net"))
        .collect();
    let peers = hosts.iter().map(|host| (host.as_str(), Peer::new(MODERN)));
    secure_servers(&stage.net, peers.collect());
    for host in &hosts {
        stage.net.dane(host, Err(Undecided::Bogus));
    }
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::DaneUnknown), "{record:?}");
    let most = OUTBOUND_SERVERS_LEFT_PER_TRY_MAX;
    assert_eq!(stage.addresses(number, most).await.len(), most);
    stage.stop().await;
}

/// The mail of a domain whose MX records nobody proves.
#[tokio::test]
async fn records_of_a_server_hold_in_a_domain_that_is_not_signed() {
    let policies: [(&str, SetUp, Option<OwnCause>); 5] = [
        ("none", |_| (), None),
        (
            "testing",
            |net| net.policy(DOMAIN, MtaStsMode::Testing, &["mx.example.org"]),
            None,
        ),
        (
            "enforce, named",
            |net| net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]),
            None,
        ),
        // Whoever forges the MX records has TLSA records of their own.
        (
            "enforce, not named",
            |net| net.policy(DOMAIN, MtaStsMode::Enforce, &["mx.example.org"]),
            Some(OwnCause::MtaStsUnmet),
        ),
        (
            "unknown",
            |net| net.unreadable(DOMAIN),
            Some(OwnCause::MtaStsUnknown),
        ),
    ];
    for (case, set_up, waits) in policies {
        let mut stage = Stage::start("dane-unsigned").await;
        // No authority can be read, and none is needed.
        let (peer, record) = vouched(FIRST);
        servers(&stage.net, vec![(FIRST, peer)]);
        tlsa(&stage.net, FIRST, vec![record.clone()]);
        set_up(&stage.net);
        let number = stage.send(TO, TEXT).await;
        let tried = stage.tried(number).await;
        let detail = stage.addresses(number, 1).await.remove(0).detail;
        match waits {
            None => {
                assert_eq!(tried.status, DeliveryStatus::Delivered, "{case}");
                assert_eq!(detail.policy, held_to(FIRST, &[record]), "{case}");
            }
            Some(cause) => {
                assert!(waits_for(&tried, cause), "{case}: {tried:?}");
                assert!(stage.net.dialed().is_empty(), "{case}");
                assert!(!matches!(detail.policy, AppliedPolicy::Dane { .. }));
            }
        }
        stage.stop().await;
    }
}

#[tokio::test]
async fn records_of_which_none_is_usable_ask_for_tls_and_no_more() {
    let (stranger, no_tls) = (good(FIRST).0, Peer::new(MODERN));
    for mode in [None, Some(MtaStsMode::Testing)] {
        for (peer, is_taken) in [(&stranger, true), (&no_tls, false)] {
            let mut stage = Stage::start("dane-unusable").await;
            secure_servers(&stage.net, vec![(FIRST, peer.clone())]);
            tlsa(&stage.net, FIRST, unusable());
            if let Some(mode) = mode {
                stage.net.policy(DOMAIN, mode, &[FIRST]);
            }
            let number = stage.send(TO, TEXT).await;
            let record = stage.tried(number).await;
            let detail = stage.addresses(number, 1).await.remove(0).detail;
            assert_eq!(detail.policy, held_to(FIRST, &unusable()));
            match is_taken {
                true => {
                    assert_eq!(record.status, DeliveryStatus::Delivered);
                    assert_eq!(kind(&detail), Some(TlsFailureKind::TlsaInvalid));
                }
                false => {
                    assert!(waits_for(&record, OwnCause::DaneUnmet), "{record:?}");
                    let no_tls = TlsFailureKind::StartTlsNotSupported;
                    assert_eq!(kind(&detail), Some(no_tls));
                }
            }
            stage.stop().await;
            if !is_taken {
                assert_nothing_was_sent(&stage.net, "no TLS");
            }
        }
    }
    // A policy that is enforced has the certificate checked.
    for is_trusted in [true, false] {
        let mut stage = Stage::start("dane-unusable-enforced").await;
        let (peer, pem) = good(FIRST);
        let trusted = match is_trusted {
            true => pem,
            false => {
                shows(FIRST, |params| {
                    let common_name = rcgen::DnType::CommonName;
                    params.distinguished_name.push(common_name, "a stranger");
                })
                .1
            }
        };
        stage.net.trust(Some(authorities(&[trusted]).await));
        secure_servers(&stage.net, vec![(FIRST, peer)]);
        tlsa(&stage.net, FIRST, unusable());
        stage.net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        match is_trusted {
            true => assert_eq!(record.status, DeliveryStatus::Delivered),
            false => assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}"),
        }
        let detail = stage.addresses(number, 1).await.remove(0).detail;
        assert!(matches!(
            detail.policy,
            AppliedPolicy::MtaSts {
                mode: PolicyMode::Enforce,
                ..
            }
        ));
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_route_has_the_names_of_the_domain_where_they_are_proven() {
    let net = Net::default();
    net.alias(DOMAIN, END);
    net.mx(DOMAIN, &[(1, FIRST)]);
    let route = Route::find(&net, &name(DOMAIN)).await.expect("a server");
    assert!(route.names.is_empty(), "{:?}", route.names);
    net.secure_mx(DOMAIN, &[(1, FIRST)]);
    let route = Route::find(&net, &name(DOMAIN)).await.expect("a server");
    assert_eq!(route.names, [DOMAIN, END]);
}

/// The names of RFC 7672, section 3.2.2, and no other.
#[tokio::test]
async fn an_authority_of_the_records_vouches_for_the_names_that_are_proven() {
    for (shown, is_secure, is_taken) in [
        (FIRST, true, true),
        (FIRST, false, true),
        (DOMAIN, true, true),
        (DOMAIN, false, false),
        (END, true, true),
        (END, false, false),
        ("other.example.net", true, false),
    ] {
        let mut stage = Stage::start("dane-authority").await;
        let (tls, authority) = shows_chain(shown);
        let peer = Peer::new(MODERN).with(tls);
        servers(&stage.net, vec![(FIRST, peer)]);
        stage.net.alias(DOMAIN, END);
        if is_secure {
            stage.net.secure_mx(DOMAIN, &[(1, FIRST)]);
        }
        tlsa(&stage.net, FIRST, vec![record(2, &authority)]);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        match is_taken {
            true => assert_eq!(record.status, DeliveryStatus::Delivered, "{shown}"),
            false => {
                assert!(waits_for(&record, OwnCause::DaneUnmet), "{shown}");
                let detail = stage.addresses(number, 1).await.remove(0).detail;
                let mismatch = TlsFailureKind::CertificateHostMismatch;
                assert_eq!(kind(&detail), Some(mismatch), "{shown}");
            }
        }
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_domain_without_mx_records_is_its_own_server_under_dane() {
    for is_secure in [true, false] {
        let mut stage = Stage::start("dane-implicit").await;
        let absent = Found::Absent(Absence::Records);
        let absent = match is_secure {
            true => InDns::Secure(absent),
            false => InDns::Insecure(absent),
        };
        stage.net.mail(DOMAIN, absent);
        let (peer, record) = vouched(DOMAIN);
        stage.net.a(DOMAIN, &[address(1)]);
        stage.net.peer(address(1), peer);
        tlsa(&stage.net, DOMAIN, vec![record]);
        // The proven absence counts as the answer: the policy is not asked.
        let elsewhere = ["mx.example.org"];
        stage.net.policy(DOMAIN, MtaStsMode::Enforce, &elsewhere);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        match is_secure {
            true => assert_eq!(record.status, DeliveryStatus::Delivered),
            false => assert!(waits_for(&record, OwnCause::MtaStsUnmet), "{record:?}"),
        }
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_connection_serves_another_domain_with_the_same_records_alone() {
    let mut stage = Stage::start("dane-again").await;
    let (peer, pem) = good(FIRST);
    let der = der(&pem);
    let domains = ["first.example", "second.example"];
    let server = |net: &Net| {
        net.a(FIRST, &[address(1)]);
        net.peer(address(1), peer.clone());
        for domain in domains {
            net.secure_mx(domain, &[(1, FIRST)]);
        }
    };
    server(&stage.net);
    let deliver = async |stage: &Stage, domain: &str| {
        let number = stage.send(&[&format!("user01@{domain}")], TEXT).await;
        let record = stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::Delivered, "{record:?}");
        // Until the connection waits for another message.
        stage.addresses(number, 1).await;
        stage.net.dialed().len()
    };
    assert_eq!(deliver(&stage, domains[0]).await, 1, "without records");
    tlsa(&stage.net, FIRST, vec![record(3, &der)]);
    assert_eq!(deliver(&stage, domains[0]).await, 2, "none was checked");
    assert_eq!(deliver(&stage, domains[1]).await, 2, "the same records");
    let changed = vec![record(3, &der), record(3, b"the next one")];
    tlsa(&stage.net, FIRST, changed.clone());
    assert_eq!(deliver(&stage, domains[1]).await, 3, "others");
    let turned = changed.into_iter().rev().collect();
    tlsa(&stage.net, FIRST, turned);
    assert_eq!(deliver(&stage, domains[0]).await, 3, "in another order");
    stage.stop().await;
}

/// What an authority vouches for depends on the domain.
#[tokio::test]
async fn a_connection_checked_by_an_authority_serves_the_domain_of_its_names() {
    let mut stage = Stage::start("dane-again-names").await;
    let (tls, authority) = shows_chain("first.example");
    let peer = Peer::new(MODERN).with(tls);
    stage.net.a(FIRST, &[address(1)]);
    stage.net.peer(address(1), peer);
    tlsa(&stage.net, FIRST, vec![record(2, &authority)]);
    for (domain, is_taken, connections) in [
        ("first.example", true, 1),
        ("first.example", true, 1),
        ("second.example", false, 2),
    ] {
        stage.net.secure_mx(domain, &[(1, FIRST)]);
        let number = stage.send(&[&format!("user01@{domain}")], TEXT).await;
        let record = stage.tried(number).await;
        assert_eq!(record.status == DeliveryStatus::Delivered, is_taken);
        stage.addresses(number, 1).await;
        assert_eq!(stage.net.dialed().len(), connections, "{domain}");
    }
    stage.stop().await;
}

#[tokio::test]
async fn what_dnssec_proves_of_a_domain_ends_its_mail_and_the_rest_does_not() {
    let enforced: SetUp = |net| net.policy(DOMAIN, MtaStsMode::Enforce, &[FIRST]);
    let with_records: SetUp = |net| tlsa(net, FIRST, unusable());
    let untold: SetUp = |net| net.dane(FIRST, Err(Undecided::Bogus));
    let nothing: SetUp = |_| ();
    let null: SetUp = |net| net.secure_mx(DOMAIN, &[(0, ".")]);
    let absent: SetUp = |net| net.mail(DOMAIN, InDns::Secure(Found::Absent(Absence::Name)));
    let ourselves: SetUp = |net| net.secure_mx(DOMAIN, &[(1, MAIL_HOST)]);
    let our_address: SetUp = |net| net.own(address(1));
    let no_address: SetUp = |net| net.a(FIRST, &[]);
    for (case, said, asks, is_final) in [
        ("takes no mail", null, enforced, true),
        ("is not there", absent, enforced, true),
        ("this server alone", ourselves, enforced, true),
        // Where a server is may be forged.
        ("an address of ours", our_address, nothing, true),
        ("an address of ours, a policy", our_address, enforced, false),
        (
            "an address of ours, records",
            our_address,
            with_records,
            false,
        ),
        ("an address of ours, untold", our_address, untold, false),
        ("no address", no_address, nothing, true),
        ("no address, a policy", no_address, enforced, false),
        ("no address, records", no_address, with_records, false),
        ("no address, untold", no_address, untold, false),
    ] {
        let mut stage = Stage::start("dane-final").await;
        let (peer, pem) = good(FIRST);
        stage.net.trust(Some(authorities(&[pem]).await));
        secure_servers(&stage.net, vec![(FIRST, peer)]);
        said(&stage.net);
        asks(&stage.net);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        let expected = match is_final {
            true => DeliveryStatus::BouncedSync,
            false => DeliveryStatus::Deferred,
        };
        assert_eq!(record.status, expected, "{case}");
        stage.stop().await;
        assert!(stage.net.dialed().is_empty(), "{case}");
    }
}

/// What a server says over a connection its records vouch for is its answer.
#[tokio::test]
async fn a_server_with_records_may_refuse_for_good() {
    let mut stage = Stage::start("dane-refuses").await;
    let (peer, record) = vouched(FIRST);
    let peer = peer.but(|line| match line {
        line if line.starts_with("RCPT") => reply("550 5.1.1 nobody"),
        _ => None,
    });
    secure_servers(&stage.net, vec![(FIRST, peer)]);
    tlsa(&stage.net, FIRST, vec![record]);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::BouncedSync);
    assert!(matches!(answer(&record), Answer::Reply(reply) if reply.code == 550));
    stage.stop().await;
}

/// A policy that does not come gives a message back to the queue, but not one a
/// server was left for: that was a try.
#[tokio::test]
async fn a_message_whose_first_server_was_left_waits_as_after_any_try() {
    let mut stage = Stage::start("dane-slow").await;
    let mut slow = Vec::new();
    for number in 0..OUTBOUND_POLICY_WAITS_MAX {
        let domain = format!("slow{number}.example");
        stage.net.silent_policy(&domain);
        stage.net.domain(&domain, 1, Peer::new(MODERN));
        slow.push(stage.send(&[&format!("user01@{domain}")], TEXT).await);
    }
    // They have every place by then.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let peers = vec![(FIRST, good(FIRST).0), (SECOND, good(SECOND).0)];
    secure_servers(&stage.net, peers);
    stage.net.dane(FIRST, Err(Undecided::Bogus));
    stage.net.silent_policy(DOMAIN);
    let number = stage.send(TO, TEXT).await;
    let record = stage.tried(number).await;
    assert!(waits_for(&record, OwnCause::MtaStsUnknown), "{record:?}");
    for number in slow {
        let record = stage.record(number).await;
        assert_eq!(record.status, DeliveryStatus::Queued);
    }
    assert!(stage.net.dialed().is_empty());
    stage.stop_now().await;
}

/// The message itself may ask for TLS, which changes nothing here.
#[tokio::test]
async fn a_message_that_asks_for_tls_goes_by_the_records_too() {
    let mut stage = Stage::start("dane-required").await;
    let (peer, record) = vouched(FIRST);
    secure_servers(&stage.net, vec![(FIRST, peer)]);
    tlsa(&stage.net, FIRST, vec![record.clone()]);
    for &requirement in TlsRequirement::ALL {
        let now = tabellarius_types::Clock::now_unix_ms(&*stage.clock);
        let message = peers::message(TO, TEXT.as_bytes(), requirement, now);
        let number = stage.queue(message).await;
        assert_eq!(stage.tried(number).await.status, DeliveryStatus::Delivered);
        let detail = stage.addresses(number, 1).await.remove(0).detail;
        let records = std::slice::from_ref(&record);
        assert_eq!(detail.policy, held_to(FIRST, records));
    }
    stage.stop().await;
}

/// The questions for its records would wait for the same answers again.
#[tokio::test]
async fn a_server_without_an_address_for_now_is_not_asked_for_its_records() {
    for is_secure in [true, false] {
        let mut stage = Stage::start("dane-unresolved").await;
        servers(&stage.net, vec![(FIRST, good(FIRST).0)]);
        if is_secure {
            stage.net.secure_mx(DOMAIN, &[(1, FIRST)]);
        }
        stage.net.a_partly(FIRST, &[]);
        let number = stage.send(TO, TEXT).await;
        let record = stage.tried(number).await;
        assert!(waits_for(&record, OwnCause::NoDnsAnswer), "{record:?}");
        assert_eq!(stage.net.asked(FIRST), 0);
        stage.stop().await;
    }
}

#[tokio::test]
async fn a_domain_the_dns_does_not_answer_about_is_left_alone_for_a_while() {
    let no_address: SetUp = |net| net.a_partly(FIRST, &[]);
    let no_records: SetUp = |net| {
        let reason = "timed out".to_owned();
        net.dane(FIRST, Err(Undecided::Unavailable { reason }));
    };
    // That one is told at once.
    let bogus: SetUp = |net| net.dane(FIRST, Err(Undecided::Bogus));
    for (case, set_up, is_paused) in [
        ("no address", no_address, true),
        ("no records", no_records, true),
        ("bogus records", bogus, false),
    ] {
        let mut stage = Stage::start("dane-unanswered").await;
        secure_servers(&stage.net, vec![(FIRST, good(FIRST).0)]);
        set_up(&stage.net);
        stage.net.domain("example.com", 9, Peer::new(MODERN));
        // Once the worker came by what was sent before.
        let round = async |stage: &Stage| {
            for _ in 0..2 {
                let other = stage.send(&["user01@example.com"], TEXT).await;
                stage.addresses(other, 1).await;
            }
        };
        let first = stage.send(TO, TEXT).await;
        let status = stage.tried(first).await.status;
        assert_eq!(status, DeliveryStatus::Deferred, "{case}");
        round(&stage).await;
        let second = stage.send(TO, TEXT).await;
        if is_paused {
            round(&stage).await;
            let status = stage.record(second).await.status;
            assert_eq!(status, DeliveryStatus::Queued, "{case}");
            stage.elapse(OUTBOUND_DOMAIN_PAUSE);
        }
        let status = stage.tried(second).await.status;
        assert_eq!(status, DeliveryStatus::Deferred, "{case}");
        stage.stop().await;
    }
}

/// Who forges the address of a server without records, or its greeting, has no
/// mail bounce that the next one would take under DANE.
#[tokio::test]
async fn a_server_that_passes_for_this_one_ends_no_mail_another_has_records_for() {
    for by_greeting in [true, false] {
        for has_records in [true, false] {
            let mut stage = Stage::start("dane-passes").await;
            let (second, record) = vouched(SECOND);
            let first = Peer::new(MODERN).but(|line| match line {
                CONNECT => reply(&format!("220 {MAIL_HOST} ESMTP")),
                _ => None,
            });
            secure_servers(&stage.net, vec![(FIRST, first), (SECOND, second)]);
            if !by_greeting {
                stage.net.own(address(1));
            }
            if has_records {
                tlsa(&stage.net, SECOND, vec![record]);
            }
            let number = stage.send(TO, TEXT).await;
            let record = stage.tried(number).await;
            let expected = match has_records {
                true => DeliveryStatus::Deferred,
                false => DeliveryStatus::BouncedSync,
            };
            assert_eq!(record.status, expected, "{by_greeting}");
            let cause = Answer::Own(OwnCause::OnlyOurselves);
            assert_eq!(answer(&record), cause, "{by_greeting}");
            stage.stop().await;
        }
    }
}
