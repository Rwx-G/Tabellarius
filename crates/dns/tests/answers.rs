//! The resolver against a nameserver on loopback (story 2.3, I/O matrix):
//! what each kind of zone answers, what the state of validation is worth,
//! and what a blocklist says.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the memory test uses the rest")]
mod support;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use support::{LINKS, Mode, Nameserver, SHORT_TTL};
use tabellarius_dns::{
    Absence, Answer, Blocklist, BlocklistAnswer, Dns, Found, RData, RecordType, Unusable,
    Validation, rdata,
};
use tabellarius_types::alert::AlertKey;
use tabellarius_types::egress::reputation::{Class, Code, Codes};
use tabellarius_types::limits::{
    BLOCKLIST_CODE_QUIET, DNS_BOGUS_REMEMBERED, DNS_CACHE_BYTES, DNS_CACHED_QUESTIONS_MAX,
    DNS_CHECK_FIRST_RETRY, DNS_CHECK_INTERVAL, DNS_CHECK_RETRY_INTERVAL, DNS_SECOND_CHECK_PATIENCE,
};

fn address(last: u8) -> Found {
    Found::Records(vec![RData::A(rdata::A(Ipv4Addr::new(192, 0, 2, last)))])
}

async fn addresses_of(dns: &Dns, name: &str) -> Answer {
    dns.lookup(name, RecordType::A).await
}

fn is_unavailable(answer: &Answer) -> bool {
    matches!(answer, Answer::Unavailable { .. })
}

fn reason(validation: Validation) -> String {
    match validation {
        Validation::Unavailable { reason } => reason,
        Validation::Available => panic!("validation works"),
    }
}

#[tokio::test]
async fn an_answer_says_whether_it_was_authenticated() {
    let server = Nameserver::start().await;
    let (dns, alerts, _) = server.resolver();
    assert!(is_unavailable(&addresses_of(&dns, "secure.test").await));
    assert_eq!(dns.check().await, Validation::Available);
    assert_eq!(dns.status().checked_at_unix_ms, Some(1_796_515_200_000));
    assert_eq!(alerts.opened(), 0);

    for (name, expected) in [
        ("secure.test", Answer::Secure(address(1))),
        ("SECURE.test.", Answer::Secure(address(1))),
        ("alias.test", Answer::Secure(address(1))),
        ("www.insecure.test", Answer::Insecure(address(2))),
        ("away.test", Answer::Insecure(address(2))),
        ("www.bogus.test", Answer::Bogus),
        ("absent.test", Answer::Secure(Found::Absent(Absence::Name))),
        (
            "absent.insecure.test",
            Answer::Insecure(Found::Absent(Absence::Name)),
        ),
        ("absent.bogus.test", Answer::Bogus),
        ("expired.test", Answer::Bogus),
        ("mixed.test", Answer::Bogus),
    ] {
        assert_eq!(addresses_of(&dns, name).await, expected, "{name}");
    }
    assert_eq!(
        dns.lookup("secure.test", RecordType::MX).await,
        Answer::Secure(Found::Absent(Absence::Records))
    );
    assert!(is_unavailable(&addresses_of(&dns, "not a..name").await));
}

#[tokio::test]
async fn nameservers_that_drop_signatures_leave_nothing_secure() {
    let server = Nameserver::start().await;
    server.set(Mode::Stripping);
    let (dns, alerts, _) = server.resolver();
    for _ in 0..2 {
        assert!(reason(dns.check().await).contains("no valid signature"));
        for (name, last) in [("secure.test", 1), ("www.insecure.test", 2)] {
            assert_eq!(
                addresses_of(&dns, name).await,
                Answer::Insecure(address(last)),
                "{name}"
            );
        }
        assert_eq!(alerts.open(), [AlertKey::dns_validation()]);
    }
    assert_eq!(alerts.opened(), 1);

    // The nameservers are replaced by better ones.
    server.set(Mode::Answering);
    assert_eq!(dns.check().await, Validation::Available);
    assert_eq!(
        addresses_of(&dns, "secure.test").await,
        Answer::Secure(address(1))
    );
    assert_eq!(alerts.open(), []);
}

#[tokio::test]
async fn an_answer_is_no_longer_secure_once_a_check_failed() {
    let server = Nameserver::start().await;
    let (dns, alerts, _) = server.resolver();
    dns.check().await;
    let secure = Answer::Secure(address(1));
    assert_eq!(addresses_of(&dns, "secure.test").await, secure);
    server.set(Mode::Stripping);
    dns.check().await;
    assert_eq!(
        addresses_of(&dns, "secure.test").await,
        Answer::Insecure(address(1))
    );
    assert_eq!(alerts.opened(), 1);
}

#[tokio::test]
async fn nameservers_that_give_no_answer_are_unavailable() {
    let server = Nameserver::start().await;
    let (dns, alerts, _) = server.resolver();
    for mode in [Mode::Silent, Mode::Failing, Mode::Refusing] {
        server.set(mode);
        reason(dns.check().await);
        assert!(
            is_unavailable(&addresses_of(&dns, "secure.test").await),
            "{mode:?}"
        );
        assert_eq!(alerts.open(), [AlertKey::dns_validation()]);
    }
    assert_eq!(alerts.opened(), 1);
}

#[tokio::test]
async fn a_key_that_cannot_be_fetched_is_not_a_broken_signature() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    server.set(Mode::WithoutKeys);
    let answer = addresses_of(&dns, "www.bogus.test").await;
    assert!(is_unavailable(&answer), "{answer:?}");
    server.set(Mode::Answering);
    assert_eq!(addresses_of(&dns, "www.bogus.test").await, Answer::Bogus);
}

#[tokio::test]
async fn a_delegation_that_cannot_be_fetched_is_not_a_broken_signature() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    // The validator asks it to find where the unsigned zone begins.
    server.never_answer("insecure.test", RecordType::NS);
    let answer = addresses_of(&dns, "www.insecure.test").await;
    let Answer::Unavailable { reason } = answer else {
        panic!("{answer:?}");
    };
    assert!(
        reason.contains("the NS records of insecure.test"),
        "{reason}"
    );
}

#[tokio::test]
async fn an_unusable_resolv_conf_is_read_again_at_the_next_check() {
    let server = Nameserver::start().await;
    let usable = std::fs::read_to_string(server.resolv_conf()).expect("written");
    let (dns, alerts, _) = server.resolver();
    std::fs::remove_file(server.resolv_conf()).expect("removed");
    assert!(reason(dns.check().await).contains("resolv.conf"));
    assert!(is_unavailable(&addresses_of(&dns, "secure.test").await));
    for unusable in ["", "# nothing\n", "search example.com\n"] {
        server.write_resolv_conf(unusable);
        assert!(reason(dns.check().await).contains("no usable nameserver"));
        assert!(is_unavailable(&addresses_of(&dns, "secure.test").await));
    }
    assert_eq!(alerts.opened(), 1);

    server.write_resolv_conf(&usable);
    assert_eq!(dns.check().await, Validation::Available);
    assert_eq!(
        addresses_of(&dns, "secure.test").await,
        Answer::Secure(address(1))
    );
    assert_eq!(alerts.open(), []);
}

#[tokio::test]
async fn a_check_asks_the_nameservers_and_keeps_the_answers_cached() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    addresses_of(&dns, "secure.test").await;
    let checks = server.times_asked(".", RecordType::SOA);
    dns.check().await;
    assert!(server.times_asked(".", RecordType::SOA) > checks);
    addresses_of(&dns, "secure.test").await;
    assert_eq!(server.times_asked("secure.test.", RecordType::A), 1);
}

#[tokio::test]
async fn own_caches_see_what_changed_and_leave_the_others_alone() {
    const ASKED: &str = "www.insecure.test";
    let server = Nameserver::start().await;
    let latest = Arc::new(AtomicU64::new(0));
    let (dns, _, _) = server.resolver_reporting(Box::new({
        let latest = Arc::clone(&latest);
        move |bytes| latest.store(bytes, Ordering::Relaxed)
    }));
    let dns = Arc::new(dns);
    let nothing = dns.with_own_caches().lookup(ASKED, RecordType::A).await;
    assert!(is_unavailable(&nothing), "no check ended: {nothing:?}");
    dns.check().await;
    let before = Answer::Insecure(address(2));
    assert_eq!(addresses_of(&dns, ASKED).await, before);
    let held = latest.load(Ordering::Relaxed);

    let first = dns.with_own_caches();
    assert_eq!(first.lookup(ASKED, RecordType::A).await, before);
    server.move_to(ASKED, Ipv4Addr::new(192, 0, 2, 7));
    let asked = server.times_asked(ASKED, RecordType::A);
    assert_eq!(first.lookup(ASKED, RecordType::A).await, before);
    assert_eq!(
        server.times_asked(ASKED, RecordType::A),
        asked,
        "it has some"
    );

    let second = dns.with_own_caches();
    let after = Answer::Insecure(address(7));
    assert_eq!(second.lookup(ASKED, RecordType::A).await, after);
    assert_eq!(
        second.lookup("secure.test", RecordType::A).await,
        Answer::Secure(address(1)),
        "it validates as well"
    );
    assert_eq!(latest.load(Ordering::Relaxed), held, "not counted there");
    assert_eq!(addresses_of(&dns, ASKED).await, before, "still cached");
}

#[tokio::test]
async fn the_caches_stay_within_their_budget() {
    let server = Nameserver::start().await;
    let highest = Arc::new(AtomicU64::new(0));
    let latest = Arc::new(AtomicU64::new(0));
    let (dns, _, _) = server.resolver_reporting(Box::new({
        let (highest, latest) = (Arc::clone(&highest), Arc::clone(&latest));
        move |bytes| {
            highest.fetch_max(bytes, Ordering::Relaxed);
            latest.store(bytes, Ordering::Relaxed);
        }
    }));
    dns.check().await;
    addresses_of(&dns, "secure.test").await;
    let one = latest.load(Ordering::Relaxed);
    assert!(one > 0);
    addresses_of(&dns, "secure.test").await;
    assert_eq!(latest.load(Ordering::Relaxed), one, "counted once");

    for number in 0..DNS_CACHED_QUESTIONS_MAX {
        let absent = Answer::Secure(Found::Absent(Absence::Name));
        assert_eq!(addresses_of(&dns, &format!("n{number}.test")).await, absent);
    }
    let highest = highest.load(Ordering::Relaxed);
    assert!(highest <= DNS_CACHE_BYTES, "{highest}");
    assert!(
        latest.load(Ordering::Relaxed) < highest,
        "a resolver with empty caches took over"
    );
    assert_eq!(
        addresses_of(&dns, "secure.test").await,
        Answer::Secure(address(1))
    );
    assert_eq!(server.times_asked("secure.test.", RecordType::A), 2);
}

/// The code `address` of a listing.
fn listing(address: Ipv4Addr) -> Code {
    Code {
        address,
        class: Class::Low,
        meaning: "a listing",
    }
}

/// By which who asks tells what is remembered from what a list just said.
#[tokio::test]
async fn a_remembered_answer_of_a_list_is_there_at_once_and_a_new_one_is_not() {
    let listings = [listing(Ipv4Addr::new(127, 0, 0, 2))];
    let list = Blocklist {
        name: "bl.test",
        zone: "bl.test.",
        codes: Codes {
            listings: &listings,
            bits: &[],
            refusals: &[],
        },
    };
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    for entry in ["listed", "absent"] {
        for is_remembered in [false, true] {
            let mut answer = std::pin::pin!(dns.blocklist(list, entry));
            let at_once =
                std::future::poll_fn(|context| Poll::Ready(answer.as_mut().poll(context))).await;
            assert_eq!(at_once.is_ready(), is_remembered, "{entry}");
            if at_once.is_pending() {
                answer.await;
            }
        }
    }
}

#[tokio::test]
async fn a_blocklist_is_believed_for_the_codes_it_documents_only() {
    const CODES: [Ipv4Addr; 2] = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)];
    const REFUSAL: Ipv4Addr = Ipv4Addr::new(127, 255, 255, 254);
    const NO_ANSWER: BlocklistAnswer = BlocklistAnswer::Unavailable(Unusable::NoAnswer);
    let listings = CODES.map(listing);
    let list = Blocklist {
        name: "bl.test.",
        zone: "bl.test.",
        codes: Codes {
            listings: &listings,
            bits: &[],
            refusals: &[],
        },
    };
    let server = Nameserver::start().await;
    let (dns, alerts, clock) = server.resolver();
    dns.check().await;
    assert_eq!(
        dns.blocklist(list, "listed").await,
        BlocklistAnswer::Listed(vec![CODES[0]])
    );
    let BlocklistAnswer::Listed(mut both) = dns.blocklist(list, "both").await else {
        panic!("listed under both codes");
    };
    both.sort();
    assert_eq!(both, CODES);
    assert_eq!(
        dns.blocklist(list, "absent").await,
        BlocklistAnswer::NotListed
    );
    assert_eq!(dns.blocklist(list, "empty").await, NO_ANSWER);
    assert_eq!(alerts.opened(), 0);

    // The same list and entry, written in another way.
    let written = Blocklist {
        name: "BL.test",
        zone: "BL.test",
        ..list
    };
    assert_eq!(
        dns.blocklist(written, "listed.").await,
        BlocklistAnswer::Listed(vec![CODES[0]])
    );

    for (list, undocumented) in [(list, "refused"), (written, "mixed")] {
        let answer = dns.blocklist(list, undocumented).await;
        let BlocklistAnswer::Unavailable(Unusable::Undocumented(codes)) = answer else {
            panic!("{undocumented}: {answer:?}");
        };
        assert!(codes.contains(&REFUSAL), "{undocumented}: {codes:?}");
        assert_eq!(codes.len() > 1, undocumented == "mixed", "{codes:?}");
        let raised = alerts.raised_codes();
        assert_eq!(raised.last(), Some(&REFUSAL), "{undocumented}");
        assert_eq!(alerts.open(), [AlertKey::blocklist_code("bl.test")]);
    }
    dns.blocklist(list, "listed").await;
    assert_eq!(alerts.open().len(), 1, "one good answer proves little");
    clock.elapse(BLOCKLIST_CODE_QUIET);
    dns.blocklist(list, "absent").await;
    assert_eq!(alerts.open(), []);
    assert_eq!(alerts.opened(), 1);

    server.set(Mode::Silent);
    assert_eq!(dns.blocklist(list, "never-asked").await, NO_ANSWER);
    assert_eq!(alerts.opened(), 1);
}

#[tokio::test]
async fn watching_checks_at_once() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    let first_check = async {
        while dns.status().checked_at_unix_ms.is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        () = dns.watch() => panic!("it watches for as long as it is polled"),
        () = first_check => {}
    }
    assert_eq!(dns.status().validation, Validation::Available);
}

const NO_NAME: Found = Found::Absent(Absence::Name);
const NO_RECORDS: Found = Found::Absent(Absence::Records);

#[tokio::test]
async fn the_mail_servers_of_a_domain_come_with_the_end_of_its_aliases() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    for (domain, expected, end) in [
        ("secure.test", Answer::Secure(NO_RECORDS), "secure.test"),
        ("ALIAS.test.", Answer::Secure(NO_RECORDS), "secure.test"),
        (
            "away.test",
            Answer::Insecure(NO_RECORDS),
            "www.insecure.test",
        ),
    ] {
        let found = dns.mail_servers(domain).await;
        assert_eq!(found, (expected, end.to_owned()), "{domain}");
    }
}

#[tokio::test]
async fn an_absence_behind_an_alias_is_as_authenticated_as_its_weakest_step() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    for (name, record_type, expected) in [
        ("nowhere.test", RecordType::A, Answer::Secure(NO_NAME)),
        ("alias.test", RecordType::MX, Answer::Secure(NO_RECORDS)),
        (
            "away-nowhere.test",
            RecordType::A,
            Answer::Insecure(NO_NAME),
        ),
        ("away.test", RecordType::MX, Answer::Insecure(NO_RECORDS)),
        // The alias is not signed: it leads anywhere.
        (
            "alias.insecure.test",
            RecordType::A,
            Answer::Insecure(address(1)),
        ),
        (
            "alias.insecure.test",
            RecordType::MX,
            Answer::Insecure(NO_RECORDS),
        ),
        (
            "nowhere.insecure.test",
            RecordType::A,
            Answer::Insecure(NO_NAME),
        ),
        ("away-bogus.test", RecordType::A, Answer::Bogus),
        ("away-bogus.test", RecordType::MX, Answer::Bogus),
    ] {
        assert_eq!(
            dns.lookup(name, record_type).await,
            expected,
            "{name} {record_type}"
        );
    }
}

#[tokio::test]
async fn an_absence_in_a_gap_with_opt_out_is_insecure() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    for (name, record_type, expected) in [
        ("absent.hashed.test", RecordType::A, Answer::Secure(NO_NAME)),
        (
            "nowhere.hashed.test",
            RecordType::A,
            Answer::Secure(NO_NAME),
        ),
        (
            "www.hashed.test",
            RecordType::MX,
            Answer::Secure(NO_RECORDS),
        ),
        (
            "absent.optout.test",
            RecordType::A,
            Answer::Insecure(NO_NAME),
        ),
        (
            "nowhere.optout.test",
            RecordType::A,
            Answer::Insecure(NO_NAME),
        ),
        // The record of the name itself says which types it has.
        (
            "www.optout.test",
            RecordType::MX,
            Answer::Secure(NO_RECORDS),
        ),
        ("www.optout.test", RecordType::A, Answer::Secure(address(4))),
        // Too costly to check, so nothing is proven (RFC 9276).
        (
            "absent.costly.test",
            RecordType::A,
            Answer::Insecure(NO_NAME),
        ),
        (
            "nowhere.costly.test",
            RecordType::A,
            Answer::Insecure(NO_NAME),
        ),
        (
            "www.costly.test",
            RecordType::MX,
            Answer::Insecure(NO_RECORDS),
        ),
    ] {
        assert_eq!(
            dns.lookup(name, record_type).await,
            expected,
            "{name} {record_type}"
        );
    }
}

#[tokio::test]
async fn an_absence_made_up_beside_an_alias_is_not_believed() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    server.set(Mode::Forging);
    for name in ["secure.test", "alias.test", "absent.test"] {
        let answer = dns.lookup(name, RecordType::TLSA).await;
        assert!(!matches!(answer, Answer::Insecure(_)), "{name}: {answer:?}");
    }
}

#[tokio::test]
async fn a_lost_packet_does_not_make_a_good_name_bogus() {
    let server = Nameserver::start().await;
    for (lost, record_type, name, expected) in [
        (
            "test",
            RecordType::DNSKEY,
            "secure.test",
            Answer::Secure(address(1)),
        ),
        (
            "test",
            RecordType::DS,
            "secure.test",
            Answer::Secure(address(1)),
        ),
        (
            "insecure.test",
            RecordType::NS,
            "www.insecure.test",
            Answer::Insecure(address(2)),
        ),
        (
            "insecure.test",
            RecordType::DS,
            "www.insecure.test",
            Answer::Insecure(address(2)),
        ),
    ] {
        let (dns, _, _) = server.resolver();
        dns.check().await;
        server.lose(lost, record_type);
        let answer = addresses_of(&dns, name).await;
        assert_eq!(answer, expected, "{lost} {record_type} lost");
    }
}

#[tokio::test]
async fn a_bogus_answer_costs_a_bounded_work_and_once_for_a_while() {
    let server = Nameserver::start().await;
    let (dns, _, clock) = server.resolver();
    dns.check().await;
    assert_eq!(addresses_of(&dns, "www.bogus.test").await, Answer::Bogus);
    let queries = server.queries();
    assert_eq!(addresses_of(&dns, "www.bogus.test").await, Answer::Bogus);
    assert_eq!(server.queries(), queries, "the verdict is remembered");
    clock.elapse(DNS_BOGUS_REMEMBERED);
    assert_eq!(addresses_of(&dns, "www.bogus.test").await, Answer::Bogus);
    assert!(server.queries() > queries);

    let deep = format!("{}bogus.test", "a.".repeat(100));
    let answer = addresses_of(&dns, &deep).await;
    assert!(is_unavailable(&answer), "{answer:?}");
    let queries = server.queries();
    assert!(is_unavailable(&addresses_of(&dns, &deep).await));
    assert_eq!(server.queries(), queries, "the verdict is remembered");
}

#[tokio::test]
async fn a_name_under_a_signed_dname_is_where_it_says() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    for (name, record_type, expected) in [
        ("www.old.test", RecordType::A, Answer::Secure(address(6))),
        ("www.old.test", RecordType::MX, Answer::Secure(NO_RECORDS)),
        ("absent.old.test", RecordType::A, Answer::Secure(NO_NAME)),
        // A limit of the library, see the crate documentation.
        ("www.capitals.test", RecordType::A, Answer::Bogus),
    ] {
        assert_eq!(
            dns.lookup(name, record_type).await,
            expected,
            "{name} {record_type}"
        );
    }
}

#[tokio::test]
async fn an_alias_answered_alone_counts_when_its_target_is_known_already() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    server.set(Mode::LinkByLink);
    let known = Answer::Secure(address(1));
    assert_eq!(addresses_of(&dns, "secure.test").await, known);
    // The second time, the answer is held too.
    for _ in 0..2 {
        assert_eq!(addresses_of(&dns, "alias.test").await, known);
        assert_eq!(
            addresses_of(&dns, "alias.insecure.test").await,
            Answer::Insecure(address(1))
        );
    }
}

#[tokio::test]
async fn an_alias_its_nameserver_does_not_confirm_is_no_answer() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    server.set(Mode::Contradicting);
    let known = Answer::Secure(address(1));
    assert_eq!(addresses_of(&dns, "secure.test").await, known);
    let answer = addresses_of(&dns, "alias.insecure.test").await;
    assert!(is_unavailable(&answer), "{answer:?}");
}

#[tokio::test]
async fn a_chain_of_aliases_that_is_too_long_is_no_absence() {
    let server = Nameserver::start().await;
    server.set(Mode::LinkByLink);
    let short = format!("link-{}.test", LINKS - 3);
    let (validating, _, _) = server.resolver();
    validating.check().await;
    let (plain, _, _) = server.resolver();
    server.set(Mode::Stripping);
    plain.check().await;
    server.set(Mode::LinkByLink);
    for (dns, secure) in [(validating, true), (plain, false)] {
        for name in ["link-0.test", "loop.test"] {
            let answer = addresses_of(&dns, name).await;
            assert!(is_unavailable(&answer), "{name}, {secure}: {answer:?}");
        }
        let answer = addresses_of(&dns, &short).await;
        let expected = if secure {
            Answer::Secure(address(5))
        } else {
            Answer::Insecure(address(5))
        };
        assert_eq!(answer, expected);
    }
}

#[tokio::test]
async fn nameservers_that_drop_denials_leave_validation_unavailable() {
    let server = Nameserver::start().await;
    server.set(Mode::WithoutDenials);
    let (dns, alerts, _) = server.resolver();
    assert!(reason(dns.check().await).contains("no valid signature"));
    assert_eq!(alerts.open(), [AlertKey::dns_validation()]);
}

#[tokio::test]
async fn one_lost_packet_does_not_end_validation() {
    let server = Nameserver::start().await;
    let (dns, alerts, _) = server.resolver();
    dns.check().await;
    server.lose(".", RecordType::SOA);
    assert_eq!(dns.check().await, Validation::Available);
    assert_eq!(alerts.opened(), 0);
}

#[tokio::test]
async fn the_quiet_period_of_a_blocklist_starts_at_its_last_bad_code() {
    let listings = [listing(Ipv4Addr::new(127, 0, 0, 2))];
    let list = Blocklist {
        name: "bl.test",
        zone: "bl.test",
        codes: Codes {
            listings: &listings,
            bits: &[],
            refusals: &[],
        },
    };
    let half = BLOCKLIST_CODE_QUIET / 2;
    let server = Nameserver::start().await;
    let (dns, alerts, clock) = server.resolver();
    dns.check().await;
    // An earlier run left its alert open.
    alerts.leave_open(AlertKey::blocklist_code("bl.test"));
    dns.blocklist(list, "listed").await;
    clock.elapse(half);
    dns.blocklist(list, "listed").await;
    assert_eq!(alerts.open().len(), 1, "too early to tell");
    clock.elapse(half);
    dns.blocklist(list, "listed").await;
    assert_eq!(alerts.open(), []);

    // A bad code long after that counts from its own time.
    clock.elapse(BLOCKLIST_CODE_QUIET);
    dns.blocklist(list, "refused").await;
    clock.elapse(half);
    dns.blocklist(list, "listed").await;
    assert_eq!(alerts.open().len(), 1);
    clock.elapse(half);
    dns.blocklist(list, "listed").await;
    assert_eq!(alerts.open(), []);
}

#[tokio::test]
async fn an_answer_that_does_not_fit_is_asked_again_over_tcp() {
    let server = Nameserver::start().await;
    server.set(Mode::Truncating);
    let (dns, _, _) = server.resolver();
    assert_eq!(dns.check().await, Validation::Available);
    let secure = Answer::Secure(address(1));
    assert_eq!(addresses_of(&dns, "secure.test").await, secure);
    assert!(server.connections() > 0);
}

#[tokio::test]
async fn lookups_follow_the_nameserver_of_the_host() {
    let first = Nameserver::start().await;
    let second = Nameserver::twin_of(&first).await;
    let (dns, alerts, _) = first.resolver();
    dns.check().await;
    let secure = Answer::Secure(address(1));
    assert_eq!(addresses_of(&dns, "secure.test").await, secure);
    let moved = std::fs::read_to_string(second.resolv_conf()).expect("written");
    first.write_resolv_conf(&moved);
    assert_eq!(dns.check().await, Validation::Available);
    assert_eq!(addresses_of(&dns, "secure.test").await, secure);
    for server in [&first, &second] {
        assert_eq!(server.times_asked("secure.test.", RecordType::A), 1);
    }
    assert_eq!(alerts.opened(), 0);
}

#[tokio::test]
async fn an_answer_that_comes_after_a_failed_check_is_insecure() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    let held = server.hold("secure.test", RecordType::A);
    let check_failed = async {
        held.asked().await;
        server.set(Mode::Stripping);
        reason(dns.check().await);
        server.set(Mode::Answering);
        held.release();
    };
    let (answer, ()) = tokio::join!(addresses_of(&dns, "secure.test"), check_failed);
    assert_eq!(answer, Answer::Insecure(address(1)));
}

#[tokio::test(start_paused = true)]
async fn a_failed_check_is_followed_by_another_sooner_than_one_that_passed() {
    let server = Nameserver::start().await;
    server.set(Mode::Failing);
    let (dns, _, _) = server.resolver();
    let checks = || server.times_asked(".", RecordType::SOA);
    // How long the next check takes to come.
    let next_check = async || {
        const STEP: Duration = Duration::from_millis(100);
        let (seen, mut waited) = (checks(), Duration::ZERO);
        while checks() == seen {
            tokio::time::sleep(STEP).await;
            waited += STEP;
        }
        waited
    };
    let around = |interval: Duration| interval.mul_f32(0.9)..interval.mul_f32(1.1);
    let seen = async {
        while dns.status().checked_at_unix_ms.is_none() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        server.set(Mode::Answering);
        let after_first = next_check().await;
        let after_success = next_check().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        server.set(Mode::Failing);
        while dns.status().validation == Validation::Available {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        server.set(Mode::Answering);
        let after_failure = next_check().await;
        assert!(
            around(DNS_CHECK_FIRST_RETRY).contains(&after_first),
            "{after_first:?}"
        );
        assert!(
            around(DNS_CHECK_RETRY_INTERVAL).contains(&after_failure),
            "{after_failure:?}"
        );
        assert!(
            around(DNS_CHECK_INTERVAL).contains(&after_success),
            "{after_success:?}"
        );
    };
    tokio::select! {
        () = dns.watch() => panic!("it watches for as long as it is polled"),
        () = seen => {}
    }
}

#[tokio::test]
async fn a_wildcard_answers_for_the_names_that_do_not_exist_alone() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    for (name, expected) in [
        ("b.wild.test", Answer::Secure(address(40))),
        ("a.b.wild.test", Answer::Secure(address(40))),
        // The wildcard by its own name, and one that another stands for.
        ("*.wild.test", Answer::Secure(address(40))),
        ("*.b.wild.test", Answer::Secure(address(40))),
        // A closer name exists, so it stands for nothing below that one.
        ("a.foo.wild.test", Answer::Bogus),
        ("*.foo.wild.test", Answer::Bogus),
        ("www.alias.wild.test", Answer::Secure(address(41))),
        ("www.any.hashed.test", Answer::Secure(address(7))),
        // An unsigned delegation may be there.
        ("www.any.optout.test", Answer::Insecure(address(7))),
        ("www.any.costly.test", Answer::Insecure(address(7))),
    ] {
        assert_eq!(addresses_of(&dns, name).await, expected, "{name}");
    }
}

#[tokio::test]
async fn a_wildcard_alias_answered_alone_needs_its_proof_too() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    server.set(Mode::LinkByLink);
    for (name, expected) in [
        ("a.b.far.wild.test", Answer::Secure(address(1))),
        ("a.foo.far.wild.test", Answer::Bogus),
    ] {
        assert_eq!(addresses_of(&dns, name).await, expected, "{name}");
    }
}

#[tokio::test]
async fn an_answer_the_resolver_refuses_is_remembered_as_long_as_it_may_be() {
    let server = Nameserver::start().await;
    let (dns, _, clock) = server.resolver();
    dns.check().await;
    let short = Duration::from_secs(SHORT_TTL.into());
    for (name, last, time) in [
        ("www.fleeting.wild.test", 43, short),
        ("www.alias.wild.test", 41, DNS_BOGUS_REMEMBERED),
    ] {
        let expected = Answer::Secure(address(last));
        assert_eq!(addresses_of(&dns, name).await, expected);
        let queries = server.queries();
        clock.elapse(time - Duration::from_millis(1));
        assert_eq!(addresses_of(&dns, name).await, expected);
        assert_eq!(server.queries(), queries, "{name} is remembered");
        clock.elapse(Duration::from_millis(1));
        assert_eq!(addresses_of(&dns, name).await, expected);
        assert!(server.queries() > queries, "{name} is asked again");
    }
}

#[tokio::test(start_paused = true)]
async fn a_first_check_that_failed_is_not_the_last_word_at_a_start() {
    let server = Nameserver::start().await;
    let moment = Duration::from_millis(20);
    for (outcomes, is_over) in [
        (&[][..], false),
        (&[Mode::Answering], true),
        (&[Mode::Failing], false),
        (&[Mode::Failing, Mode::Answering], true),
        (&[Mode::Failing, Mode::Failing], true),
    ] {
        let (dns, _, _) = server.resolver();
        for &mode in outcomes {
            server.set(mode);
            dns.check().await;
        }
        let waited = tokio::time::timeout(moment, dns.checks_at_start()).await;
        assert_eq!(waited.is_ok(), is_over, "{} checks", outcomes.len());
    }
    // No second one comes.
    let (dns, _, _) = server.resolver();
    server.set(Mode::Failing);
    dns.check().await;
    let second = Duration::from_secs(1);
    let mut waiting = std::pin::pin!(dns.checks_at_start());
    let early = tokio::time::timeout(DNS_SECOND_CHECK_PATIENCE - second, &mut waiting).await;
    assert!(early.is_err());
    let late = tokio::time::timeout(2 * second, &mut waiting).await;
    assert!(late.is_ok());
}
