//! Verifications over answers made up here.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_dns::{Absence, Answer, Found, RData, RecordType, rdata};
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::CLIENT_HOST_NAMES_MAX;

use crate::{Answering, Check, Dnssec, Lookup, Outcome, Report, Subject, Verifier};

const DOMAIN: &str = "example.org";
const MAIL_HOST: &str = "mail.example.com";
const CLIENT: &str = "imap.example.org";
const DERIVED: [&str; 2] = ["autoconfig.example.org", "mta-sts.example.org"];

/// The answers of the DNS. A question without one is about an absent name.
#[derive(Clone, Default)]
struct Zone(Vec<(String, RecordType, Answer)>);

impl Zone {
    /// Gives `answer` in place of the one there was.
    fn with(mut self, name: &str, record_type: RecordType, answer: Answer) -> Self {
        self.0
            .retain(|(of, of_type, _)| of != name || *of_type != record_type);
        self.0.push((name.to_owned(), record_type, answer));
        self
    }

    /// Every record as it should be.
    fn right() -> Self {
        let mut zone = Self::default().with(DOMAIN, RecordType::MX, mx(&[(10, MAIL_HOST)]));
        for name in [MAIL_HOST, CLIENT, DERIVED[0], DERIVED[1]] {
            zone = zone
                .with(name, RecordType::A, a(&[1]))
                .with(name, RecordType::AAAA, aaaa(&[1]));
        }
        zone
    }
}

impl Lookup for Zone {
    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
        let answer = self
            .0
            .iter()
            .find(|(of, of_type, _)| of == name && *of_type == record_type)
            .map_or_else(absent, |(_, _, answer)| answer.clone());
        Box::pin(async move { answer })
    }
}

fn absent() -> Answer {
    Answer::Secure(Found::Absent(Absence::Name))
}

fn a(last: &[u8]) -> Answer {
    let records = last
        .iter()
        .map(|&last| RData::A(rdata::A([192, 0, 2, last].into())))
        .collect();
    Answer::Secure(Found::Records(records))
}

fn aaaa(last: &[u16]) -> Answer {
    let records = last
        .iter()
        .map(|&last| RData::AAAA(rdata::AAAA([0x2001, 0xdb8, 0, 0, 0, 0, 0, last].into())))
        .collect();
    Answer::Secure(Found::Records(records))
}

fn mx(records: &[(u16, &str)]) -> Answer {
    let records = records
        .iter()
        .map(|&(preference, exchanger)| {
            // Complete, as every name of an answer.
            let complete = format!("{}.", exchanger.trim_end_matches('.'));
            RData::MX(rdata::MX::new(
                preference,
                complete.parse().expect("a name"),
            ))
        })
        .collect();
    Answer::Secure(Found::Records(records))
}

fn insecure(answer: Answer) -> Answer {
    match answer {
        Answer::Secure(found) => Answer::Insecure(found),
        other => other,
    }
}

fn unavailable() -> Answer {
    Answer::Unavailable {
        reason: "no answer in time".to_owned(),
    }
}

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

fn hosts() -> HostSet {
    let mut hosts = HostSet::new(name(MAIL_HOST)).expect("short enough");
    for (domain, client) in [(DOMAIN, CLIENT), ("example.net", "imap.example.net")] {
        hosts
            .add_domain(&name(domain), &[name(client)].into())
            .expect("short enough");
    }
    hosts
}

/// A verifier that asks `dns` each time.
fn asking(dns: impl Lookup + 'static) -> Verifier {
    let dns: Arc<dyn Lookup> = Arc::new(dns);
    Verifier::new(move || Arc::clone(&dns))
}

async fn verify(zone: Zone) -> Report {
    asking(zone).verify(&hosts(), &name(DOMAIN)).await
}

/// The one check of `subject` about `about`.
#[track_caller]
fn check<'a>(report: &'a Report, subject: Subject, about: &str) -> &'a Check {
    let mut found = report
        .checks
        .iter()
        .filter(|check| check.subject == subject && check.name.as_str() == about);
    let check = found.next().expect("checked");
    assert_eq!(found.next(), None, "checked twice");
    check
}

/// Asserts that a check failed, having found and asking for these texts.
#[track_caller]
fn assert_failed(check: &Check, in_found: &str, in_publish: &str) {
    let Outcome::Failed { found, publish } = &check.outcome else {
        panic!("{check:?}")
    };
    assert!(found.contains(in_found), "{in_found}: {found}");
    assert!(publish.contains(in_publish), "{in_publish}: {publish}");
}

#[track_caller]
fn assert_not_known(check: &Check, in_reason: &str) {
    let Outcome::NotKnown { reason } = &check.outcome else {
        panic!("{check:?}")
    };
    assert!(reason.contains(in_reason), "{in_reason}: {reason}");
}

#[track_caller]
fn assert_passed(check: &Check, in_found: &str) {
    let Outcome::Passed { found } = &check.outcome else {
        panic!("{check:?}")
    };
    assert!(found.contains(in_found), "{in_found}: {found}");
}

#[tokio::test]
async fn a_domain_whose_records_are_right_passes() {
    let report = verify(Zone::right()).await;
    assert!(report.passed(), "{report:?}");
    let checked: Vec<_> = report
        .checks
        .iter()
        .map(|check| (check.subject, check.name.as_str(), check.dnssec))
        .collect();
    let address = |name| (Subject::Address, name, Dnssec::Secure);
    assert_eq!(
        checked,
        [
            (Subject::MailExchanger, DOMAIN, Dnssec::Secure),
            (Subject::MailHost, MAIL_HOST, Dnssec::Secure),
            address(DERIVED[0]),
            address(CLIENT),
            address(DERIVED[1]),
        ],
        "and no name of another domain"
    );
    assert_passed(&report.checks[0], "MX 10 mail.example.com.");
    assert_passed(&report.checks[1], "192.0.2.1, 2001:db8::1");
}

#[tokio::test]
async fn the_mail_host_must_be_the_best_mail_exchanger() {
    let other = "mx.example.net";
    for records in [
        &[(10, "MAIL.example.com")][..],
        &[(20, other), (10, MAIL_HOST)],
        &[(0, MAIL_HOST), (0, MAIL_HOST)],
    ] {
        let report = verify(Zone::right().with(DOMAIN, RecordType::MX, mx(records))).await;
        assert!(report.passed(), "{records:?}: {report:?}");
    }
    let publish = "example.org. MX 10 mail.example.com.";
    for (answer, found) in [
        (mx(&[(10, MAIL_HOST), (5, other)]), "MX 5 mx.example.net."),
        // Senders pick either.
        (mx(&[(10, MAIL_HOST), (10, other)]), "MX 10 mx.example.net."),
        (mx(&[(10, other)]), "MX 10 mx.example.net."),
        (mx(&[(0, ".")]), "null MX"),
        (absent(), "no MX"),
        (
            Answer::Insecure(Found::Absent(Absence::Records)),
            "no MX record",
        ),
    ] {
        let dnssec = Dnssec::of(&answer);
        let report = verify(Zone::right().with(DOMAIN, RecordType::MX, answer)).await;
        assert!(!report.passed());
        let check = check(&report, Subject::MailExchanger, DOMAIN);
        assert_failed(check, found, publish);
        assert_eq!(check.dnssec, dnssec);
    }
}

#[tokio::test]
async fn a_name_leads_to_the_server_only_by_its_addresses() {
    // Fewer addresses than the mail host has are still its own.
    let fewer = Zone::right().with(CLIENT, RecordType::AAAA, absent());
    assert!(verify(fewer).await.passed());

    for (zone, found) in [
        (
            Zone::right().with(CLIENT, RecordType::A, a(&[9])),
            "192.0.2.9",
        ),
        // One of them is enough for some clients to go elsewhere.
        (
            Zone::right().with(CLIENT, RecordType::A, a(&[1, 9])),
            "192.0.2.1, 192.0.2.9",
        ),
        (
            Zone::right().with(CLIENT, RecordType::AAAA, aaaa(&[9])),
            "2001:db8::9",
        ),
        (
            Zone::right().with(CLIENT, RecordType::A, absent()).with(
                CLIENT,
                RecordType::AAAA,
                absent(),
            ),
            "no address",
        ),
    ] {
        let report = verify(zone).await;
        assert!(!report.passed());
        let checked = check(&report, Subject::Address, CLIENT);
        assert_failed(checked, found, "imap.example.org. CNAME mail.example.com.");
        assert_failed(checked, found, "addresses 192.0.2.1, 2001:db8::1");
        for name in DERIVED {
            assert_passed(check(&report, Subject::Address, name), "192.0.2.1");
        }
    }
}

#[tokio::test]
async fn without_the_mail_host_no_address_can_be_judged() {
    let no_mail_host = |answer: Answer| {
        Zone::right()
            .with(MAIL_HOST, RecordType::A, answer.clone())
            .with(MAIL_HOST, RecordType::AAAA, answer)
    };
    let report = verify(no_mail_host(absent())).await;
    assert_failed(
        check(&report, Subject::MailHost, MAIL_HOST),
        "no address",
        "mail.example.com.",
    );
    assert_not_known(check(&report, Subject::Address, CLIENT), MAIL_HOST);

    let report = verify(no_mail_host(unavailable())).await;
    let mail_host = check(&report, Subject::MailHost, MAIL_HOST);
    assert_not_known(mail_host, "in time");
    assert_eq!(mail_host.dnssec, Dnssec::NotKnown);
    assert_not_known(check(&report, Subject::Address, CLIENT), MAIL_HOST);

    let report = verify(no_mail_host(Answer::Bogus)).await;
    let mail_host = check(&report, Subject::MailHost, MAIL_HOST);
    assert_failed(mail_host, "bogus", MAIL_HOST);
    assert_not_known(check(&report, Subject::Address, CLIENT), MAIL_HOST);
}

/// Each family of addresses is judged by itself.
#[tokio::test]
async fn a_wrong_address_is_a_failure_whatever_became_of_the_other_family() {
    for unknown in [unavailable(), Answer::Bogus] {
        let half = Zone::right().with(MAIL_HOST, RecordType::AAAA, unknown.clone());
        let report = verify(half.clone()).await;
        let mail_host = check(&report, Subject::MailHost, MAIL_HOST);
        if unknown == Answer::Bogus {
            assert_failed(mail_host, "bogus", MAIL_HOST);
        } else {
            assert_not_known(mail_host, "AAAA records: no answer in time");
            assert_not_known(mail_host, "found 192.0.2.1");
        }
        let client = check(&report, Subject::Address, CLIENT);
        assert_not_known(client, "the AAAA records of mail.example.com");
        assert_not_known(client, "found 192.0.2.1, 2001:db8::1");

        let wrong = half.clone().with(CLIENT, RecordType::A, a(&[9]));
        let report = verify(wrong).await;
        let client = check(&report, Subject::Address, CLIENT);
        assert_failed(
            client,
            "192.0.2.9",
            "imap.example.org. CNAME mail.example.com.",
        );
        let Outcome::Failed { publish, .. } = &client.outcome else {
            panic!("{client:?}")
        };
        assert!(!publish.contains("192.0.2.1"), "only a part: {publish}");

        // Nothing of it depends on the family that is not known.
        let right = half.with(CLIENT, RecordType::AAAA, absent());
        let report = verify(right).await;
        assert_passed(check(&report, Subject::Address, CLIENT), "192.0.2.1");
    }
    // The mail host has no address of that family, which is known.
    let zone = Zone::right().with(MAIL_HOST, RecordType::AAAA, absent());
    let report = verify(zone).await;
    assert_passed(check(&report, Subject::MailHost, MAIL_HOST), "192.0.2.1");
    let client = check(&report, Subject::Address, CLIENT);
    assert_failed(client, "2001:db8::1", "addresses 192.0.2.1");
}

#[tokio::test]
async fn an_address_nobody_outside_reaches_fails_the_mail_host_and_is_named() {
    for (address, kind) in [
        ("127.0.0.1", "loopback"),
        ("0.0.0.0", "unspecified"),
        ("169.254.1.1", "link-local"),
        ("10.0.0.10", "private"),
        ("172.31.255.255", "private"),
        ("192.168.1.1", "private"),
        ("100.64.0.0", "shared"),
        ("100.127.255.255", "shared"),
        ("224.0.0.1", "multicast"),
        ("255.255.255.255", "broadcast"),
        ("::1", "loopback"),
        ("::", "unspecified"),
        ("fe80::1", "link-local"),
        ("fd00::1", "private"),
        ("ff02::1", "multicast"),
        ("::ffff:10.0.0.10", "IPv4"),
        ("::ffff:192.0.2.1", "IPv4"),
    ] {
        // Behind so many others that what was found is cut.
        let many: Vec<u8> = (1..=100).collect();
        let zone = Zone::right().with(MAIL_HOST, RecordType::A, a(&many));
        let (record_type, found, record) = match address.parse().expect("an address") {
            IpAddr::V4(v4) => (RecordType::A, a(&many), RData::A(rdata::A(v4))),
            IpAddr::V6(v6) => (RecordType::AAAA, aaaa(&[1]), RData::AAAA(rdata::AAAA(v6))),
        };
        let Answer::Secure(Found::Records(mut records)) = found else {
            panic!("records")
        };
        records.push(record);
        let answer = Answer::Secure(Found::Records(records));
        let report = verify(zone.with(MAIL_HOST, record_type, answer)).await;
        let mail_host = check(&report, Subject::MailHost, MAIL_HOST);
        assert_failed(mail_host, &format!("{address} is "), "mail.example.com.");
        assert_failed(mail_host, kind, "public addresses");
    }
    for address in [
        "100.63.255.255",
        "100.128.0.0",
        "172.32.0.1",
        "198.51.100.1",
    ] {
        let address = RData::A(rdata::A(address.parse().expect("an address")));
        let answer = Answer::Secure(Found::Records(vec![address]));
        let report = verify(Zone::right().with(MAIL_HOST, RecordType::A, answer)).await;
        assert_passed(check(&report, Subject::MailHost, MAIL_HOST), "2001:db8::1");
    }
    // Nobody is told to publish it for another name.
    let private = RData::A(rdata::A([10, 0, 0, 10].into()));
    let private = Answer::Secure(Found::Records(vec![private]));
    let report = verify(Zone::right().with(MAIL_HOST, RecordType::A, private)).await;
    let client = check(&report, Subject::Address, CLIENT);
    assert_failed(client, "192.0.2.1", "only the addresses 2001:db8::1");
    let Outcome::Failed { publish, .. } = &client.outcome else {
        panic!("{client:?}")
    };
    assert!(!publish.contains("10.0.0.10"), "{publish}");
}

/// An MX record must not name an alias (RFC 2181, section 10.3).
#[tokio::test]
async fn a_mail_host_that_is_an_alias_fails() {
    let target = RData::CNAME(rdata::CNAME("host.example.net.".parse().expect("a name")));
    let alias = Answer::Secure(Found::Records(vec![target]));
    let zone = Zone::right().with(MAIL_HOST, RecordType::CNAME, alias);
    // Its addresses are bogus or not: the alias goes in either case.
    let bogus = zone.clone().with(MAIL_HOST, RecordType::A, Answer::Bogus);
    for zone in [zone, bogus] {
        let report = verify(zone).await;
        let mail_host = check(&report, Subject::MailHost, MAIL_HOST);
        assert_failed(
            mail_host,
            "CNAME host.example.net.",
            "in place of its CNAME",
        );
        assert_failed(
            mail_host,
            "alias",
            "A and AAAA records of mail.example.com.",
        );
    }
    for (answer, dnssec) in [
        (unavailable(), Dnssec::NotKnown),
        (Answer::Bogus, Dnssec::Bogus),
    ] {
        let report = verify(Zone::right().with(MAIL_HOST, RecordType::CNAME, answer)).await;
        let mail_host = check(&report, Subject::MailHost, MAIL_HOST);
        assert_eq!(mail_host.dnssec, dnssec);
        if dnssec == Dnssec::Bogus {
            assert_failed(mail_host, "bogus", MAIL_HOST);
        } else {
            assert_not_known(mail_host, "CNAME records: no answer in time");
        }
    }
}

/// A record corrected between two verifications counts in the second.
#[tokio::test]
async fn each_verification_asks_anew() {
    let dns = Arc::new(Mutex::new((Zone::default(), 0)));
    let begun = Arc::clone(&dns);
    let verifier = Verifier::new(move || {
        let mut dns = begun.lock().expect("not poisoned");
        dns.1 += 1;
        // As caches filled at the start would hold it.
        Arc::new(dns.0.clone())
    });
    let (hosts, domain) = (hosts(), name(DOMAIN));
    assert!(!verifier.verify(&hosts, &domain).await.passed());
    dns.lock().expect("not poisoned").0 = Zone::right();
    assert!(verifier.verify(&hosts, &domain).await.passed());
    assert_eq!(
        dns.lock().expect("not poisoned").1,
        2,
        "shared by its lookups"
    );
}

#[tokio::test]
async fn a_dns_that_does_not_answer_is_neither_right_nor_wrong() {
    #[derive(Clone)]
    struct Down;
    impl Lookup for Down {
        fn lookup<'a>(&'a self, _: &'a str, _: RecordType) -> Answering<'a> {
            Box::pin(async { unavailable() })
        }
    }
    let report = asking(Down).verify(&hosts(), &name(DOMAIN)).await;
    assert!(!report.passed());
    for check in &report.checks {
        assert_not_known(check, "no answer in time");
        assert_eq!(check.dnssec, Dnssec::NotKnown);
    }

    // What was found is enough to fail, whatever the other answer was.
    let zone = Zone::right().with(CLIENT, RecordType::A, a(&[9])).with(
        CLIENT,
        RecordType::AAAA,
        unavailable(),
    );
    let report = verify(zone).await;
    assert_failed(
        check(&report, Subject::Address, CLIENT),
        "192.0.2.9",
        "CNAME",
    );
    // What was found is not enough to pass.
    let zone = Zone::right().with(CLIENT, RecordType::AAAA, unavailable());
    let report = verify(zone).await;
    assert_not_known(check(&report, Subject::Address, CLIENT), "in time");
}

#[tokio::test]
async fn signatures_that_do_not_hold_are_a_failure() {
    for (about, record_type, subject) in [
        (DOMAIN, RecordType::MX, Subject::MailExchanger),
        (MAIL_HOST, RecordType::A, Subject::MailHost),
        (CLIENT, RecordType::AAAA, Subject::Address),
    ] {
        let report = verify(Zone::right().with(about, record_type, Answer::Bogus)).await;
        assert!(!report.passed());
        let check = check(&report, subject, about);
        assert_failed(check, "bogus", about);
        assert_eq!(check.dnssec, Dnssec::Bogus);
    }
}

/// The zone to repair first is the one the others lead to.
#[tokio::test]
async fn a_bogus_mail_host_is_to_be_repaired_before_the_names_that_lead_to_it() {
    let zone = Zone::right()
        .with(MAIL_HOST, RecordType::A, Answer::Bogus)
        .with(CLIENT, RecordType::A, Answer::Bogus);
    let report = verify(zone).await;
    let client = check(&report, Subject::Address, CLIENT);
    assert_failed(client, "bogus", "still bogus");
    let Outcome::Failed { publish, .. } = &client.outcome else {
        panic!("{client:?}")
    };
    let at = |name| publish.find(name).expect("named");
    assert!(at(MAIL_HOST) < at(CLIENT), "{publish}");
}

#[tokio::test]
async fn a_check_is_as_secure_as_its_weakest_answer() {
    let zone = Zone::right().with(CLIENT, RecordType::AAAA, insecure(aaaa(&[1])));
    let report = verify(zone).await;
    assert!(report.passed(), "an unsigned zone is no failure");
    assert_eq!(
        check(&report, Subject::Address, CLIENT).dnssec,
        Dnssec::Insecure
    );
    assert_eq!(
        check(&report, Subject::MailHost, MAIL_HOST).dnssec,
        Dnssec::Secure
    );
}

#[tokio::test]
async fn a_long_answer_is_cut() {
    let many: Vec<u8> = (1..=200).collect();
    let report = verify(Zone::right().with(CLIENT, RecordType::A, a(&many))).await;
    let Outcome::Failed { found, .. } = &check(&report, Subject::Address, CLIENT).outcome else {
        panic!("{report:?}")
    };
    assert!(found.contains(" more"), "{found}");
    assert!(found.len() < 1000, "{found}");
}

/// Records made from a part of the addresses would be wrong.
#[tokio::test]
async fn what_to_publish_is_never_cut() {
    let many: Vec<u8> = (1..=200).collect();
    let zone = Zone::right().with(MAIL_HOST, RecordType::A, a(&many)).with(
        CLIENT,
        RecordType::A,
        a(&[201]),
    );
    let report = verify(zone).await;
    let client = check(&report, Subject::Address, CLIENT);
    for last in many {
        assert_failed(client, "192.0.2.201", &format!("192.0.2.{last}, "));
    }
    assert_failed(client, "192.0.2.201", "2001:db8::1");
}

/// A verification has the time of one request, whatever the number of names.
#[tokio::test(start_paused = true)]
async fn the_lookups_run_at_once() {
    const SLOW: Duration = Duration::from_secs(20);
    struct Slow;
    impl Lookup for Slow {
        fn lookup<'a>(&'a self, _: &'a str, _: RecordType) -> Answering<'a> {
            Box::pin(async {
                tokio::time::sleep(SLOW).await;
                unavailable()
            })
        }
    }
    let mut hosts = HostSet::new(name(MAIL_HOST)).expect("short enough");
    let clients = (0..CLIENT_HOST_NAMES_MAX)
        .map(|index| name(&format!("h{index}.example.org")))
        .collect();
    hosts
        .add_domain(&name(DOMAIN), &clients)
        .expect("short enough");
    let verifier = asking(Slow);
    let (hosts, domain) = (&hosts, name(DOMAIN));
    let verifying = verifier.verify(hosts, &domain);
    let report = tokio::time::timeout(SLOW + Duration::from_millis(10), verifying)
        .await
        .expect("no longer than the slowest");
    assert_eq!(report.checks.len(), 2 + DERIVED.len() + clients.len());
}

/// A lookup that dies does not take the others with it.
#[tokio::test]
async fn a_lookup_that_dies_leaves_its_check_not_known() {
    struct Dying(Zone);
    impl Lookup for Dying {
        fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
            assert_ne!(record_type, RecordType::MX, "the test asks for this panic");
            self.0.lookup(name, record_type)
        }
    }
    let report = asking(Dying(Zone::right()))
        .verify(&hosts(), &name(DOMAIN))
        .await;
    assert_not_known(
        check(&report, Subject::MailExchanger, DOMAIN),
        "did not come to its end",
    );
    assert_passed(check(&report, Subject::Address, CLIENT), "192.0.2.1");
}
