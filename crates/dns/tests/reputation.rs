//! The services of the catalog, asked through a nameserver of the tests: the
//! zones are those of the fixture, never a real one.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use hickory_resolver::proto::rr::RecordType;
use tabellarius_crypto::FileDigest;
use tabellarius_dns::{
    Absence, Answer, Blocklist, BlocklistAnswer, Found, Question, TestResult, Unusable, self_test,
};
use tabellarius_types::alert::AlertKey;
use tabellarius_types::egress::reputation::{
    Asked, DigestForm, Expected, KeyedZone, Provider, SelfTest, Service, Source, TestEntry,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    DNS_CACHE_BYTES, DNS_CACHE_BYTES_PER_QUESTION, DNS_LISTS_CACHE_BYTES,
};

use support::{Mode, Nameserver, name};

const LISTED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const REFUSAL: Ipv4Addr = Ipv4Addr::new(127, 255, 255, 254);
const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// The service `name` of the catalog, with its zones in the fixture.
fn moved_to(name: &str, zone: &'static str) -> Service {
    Service {
        public_zone: Some(zone),
        keyed_zone: Some(KeyedZone {
            provider: Provider::Spamhaus,
            after_key: zone,
        }),
        ..*Service::named(name).expect("in the catalog")
    }
}

/// One whose test entry has one code, with the refusals of Spamhaus.
fn at(zone: &'static str) -> Service {
    let zen = Service::named("spamhaus-zen").expect("in the catalog");
    let psbl = moved_to("psbl", zone);
    let mut codes = zen.codes;
    codes.listings = &zen.codes.listings[..2];
    Service { codes, ..psbl }
}

#[tokio::test]
async fn the_self_test_tells_each_way_a_list_does_not_answer() {
    let server = Nameserver::start().await;
    let (dns, alerts, _) = server.resolver();
    dns.check().await;
    for (zone, expected) in [
        ("passes.test", TestResult::Passed),
        ("refuses.test", TestResult::Refused(REFUSAL, "")),
        ("half.test", TestResult::Refused(REFUSAL, "")),
        ("nothing.test", TestResult::TestEntryNotListed),
        (
            "other.test",
            TestResult::OtherCodes(vec![Ipv4Addr::new(127, 0, 0, 3)]),
        ),
        (
            "unknown.test",
            TestResult::OtherCodes(vec![Ipv4Addr::new(127, 0, 0, 77)]),
        ),
        (
            "beside.test",
            TestResult::OtherCodes(vec![LISTED, Ipv4Addr::new(127, 0, 0, 77)]),
        ),
        (
            "hijacked.test",
            TestResult::OtherCodesForClean(vec![Ipv4Addr::new(198, 51, 100, 1)]),
        ),
        ("everything.test", TestResult::ListsEverything),
    ] {
        let service = at(zone);
        let found = dns.test_reputation(&service, None, Asked::Ipv4).await;
        let found = match found.expect("asked") {
            TestResult::Refused(code, why) => {
                assert!(why.contains("open resolver"), "{why}");
                TestResult::Refused(code, "")
            }
            // The order of the records of an answer is nobody's.
            TestResult::OtherCodes(mut codes) => {
                codes.sort();
                TestResult::OtherCodes(codes)
            }
            found => found,
        };
        assert_eq!(found, expected, "{zone}");
        assert!(!found.to_string().contains(zone), "{found}");
    }
    // The caller alone knows what a failure means for the service.
    assert_eq!(alerts.opened(), 0);
    let passes = at("passes.test");
    assert_eq!(
        dns.test_reputation(&passes, None, Asked::Domain).await,
        None
    );

    server.set(Mode::Silent);
    let silent = at("never-asked.test");
    assert_eq!(
        dns.test_reputation(&silent, None, Asked::Ipv4).await,
        Some(TestResult::NoAnswer)
    );
}

const OTHER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 77);

fn listed(codes: &[Ipv4Addr]) -> BlocklistAnswer {
    BlocklistAnswer::Listed(codes.to_vec())
}

fn undocumented(codes: &[Ipv4Addr]) -> BlocklistAnswer {
    BlocklistAnswer::Unavailable(Unusable::Undocumented(codes.to_vec()))
}

/// What the self-test finds in a list that says `about_listed` and
/// `about_clean`.
async fn judged(
    expected: Expected<'_>,
    about_listed: &BlocklistAnswer,
    about_clean: &BlocklistAnswer,
) -> TestResult {
    let entry = |text| TestEntry {
        text,
        source: Source::Ours,
    };
    let test = SelfTest {
        listed: entry("listed"),
        expected,
        clean: entry("clean"),
    };
    self_test(test, |entry| async move {
        match entry.as_str() {
            "listed" => about_listed.clone(),
            _ => about_clean.clone(),
        }
    })
    .await
}

/// A list passes in one way alone, whatever it says about both entries.
#[tokio::test]
async fn a_list_passes_with_the_codes_it_documents_and_a_clean_entry_it_does_not_list() {
    use BlocklistAnswer::{NotListed, Unavailable};
    const REFUSED: BlocklistAnswer = Unavailable(Unusable::Refused(REFUSAL, "blocked"));
    const NO_ANSWER: BlocklistAnswer = Unavailable(Unusable::NoAnswer);
    const REFUSES: TestResult = TestResult::Refused(REFUSAL, "blocked");
    let second = Ipv4Addr::new(127, 0, 0, 4);
    let one = Expected::Exactly(&[LISTED]);
    let both = [LISTED, second];
    let two = Expected::Exactly(&both);
    let good = listed(&[LISTED]);
    let codes = |codes: &[Ipv4Addr]| TestResult::OtherCodes(codes.to_vec());
    for (expected, about_listed, about_clean, found) in [
        (one, good.clone(), NotListed, TestResult::Passed),
        (
            two,
            listed(&[second, LISTED]),
            NotListed,
            TestResult::Passed,
        ),
        (two, good.clone(), NotListed, codes(&[LISTED])),
        (
            two,
            undocumented(&[LISTED, OTHER]),
            NotListed,
            codes(&[LISTED, OTHER]),
        ),
        (one, listed(&both), NotListed, codes(&both)),
        (
            one,
            undocumented(&[LISTED, OTHER]),
            NotListed,
            codes(&[LISTED, OTHER]),
        ),
        (
            Expected::AnyListing,
            listed(&[second]),
            NotListed,
            TestResult::Passed,
        ),
        (
            Expected::AnyListing,
            undocumented(&[OTHER]),
            NotListed,
            codes(&[OTHER]),
        ),
        (one, NotListed, NotListed, TestResult::TestEntryNotListed),
        (one, NO_ANSWER, NotListed, TestResult::NoAnswer),
        (one, good.clone(), NO_ANSWER, TestResult::NoAnswer),
        (one, good.clone(), good.clone(), TestResult::ListsEverything),
        (
            one,
            good.clone(),
            undocumented(&[OTHER]),
            TestResult::OtherCodesForClean(vec![OTHER]),
        ),
        // A refusal explains whatever the other entry got.
        (one, REFUSED, good.clone(), REFUSES),
        (one, good, REFUSED, REFUSES),
        (one, NotListed, REFUSED, REFUSES),
        (one, NO_ANSWER, REFUSED, REFUSES),
        (one, undocumented(&[OTHER]), REFUSED, REFUSES),
    ] {
        let result = judged(expected, &about_listed, &about_clean).await;
        assert_eq!(
            result, found,
            "{expected:?} {about_listed:?} {about_clean:?}"
        );
    }
}

/// The test entry of a list by bits has every bit the operator documents, and
/// may have more once a list is added.
#[tokio::test]
async fn a_list_by_bits_passes_with_the_bits_it_documents() {
    let of_bits = Service::CATALOG.iter().flat_map(|service| {
        let tests = service.asked.iter();
        tests.filter_map(|(_, test)| match test.expected {
            Expected::Bits(bits) => Some((service.name(), bits)),
            _ => None,
        })
    });
    let mut seen = 0;
    for (name, bits) in of_bits {
        seen += 1;
        let test = async |octet| {
            // Some bit of the entry is one no listing has.
            let answer = undocumented(&[Ipv4Addr::new(127, 0, 0, octet)]);
            judged(Expected::Bits(bits), &answer, &BlocklistAnswer::NotListed).await
        };
        assert_eq!(test(bits).await, TestResult::Passed, "{name}");
        assert_eq!(test(bits | 128).await, TestResult::Passed, "{name}");
        for missing in (0..8).map(|place| 1 << place).filter(|bit| bits & bit != 0) {
            let found = test(bits & !missing).await;
            assert!(matches!(found, TestResult::OtherCodes(_)), "{name} {found}");
        }
        for elsewhere in [
            vec![Ipv4Addr::new(127, 0, 1, bits)],
            vec![Ipv4Addr::new(127, 0, 0, bits); 2],
        ] {
            let answer = undocumented(&elsewhere);
            let clean = BlocklistAnswer::NotListed;
            let found = judged(Expected::Bits(bits), &answer, &clean).await;
            assert_eq!(found, TestResult::OtherCodes(elsewhere), "{name}");
        }
    }
    assert!(seen > 0);
}

#[test]
fn a_failed_test_is_told_with_its_codes_and_the_key_there_is() {
    for silent in [TestResult::TestEntryNotListed, TestResult::NoAnswer] {
        assert!(!silent.to_string().contains("key"), "{silent}");
        assert!(silent.told(true).ends_with(", or the key is wrong"));
    }
    for with_code in [
        TestResult::Refused(OTHER, "blocked"),
        TestResult::OtherCodes(vec![LISTED, OTHER]),
        TestResult::OtherCodesForClean(vec![OTHER]),
    ] {
        assert!(with_code.told(true).contains("127.0.0.77"), "{with_code}");
        assert!(!with_code.told(true).contains("key"), "{with_code}");
        assert!(!with_code.to_string().contains("everything"));
    }
}

/// A name that is there without an address is no answer of a list that works.
#[tokio::test]
async fn a_name_without_an_address_is_not_one_that_is_not_listed() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    let passes = at("passes.test");
    let entry = "text";
    let found = dns
        .lookup(&format!("{entry}.passes.test"), RecordType::A)
        .await;
    let nothing = Found::Absent(Absence::Records);
    assert_eq!(found, Answer::Secure(nothing));
    let list = Blocklist {
        name: passes.name(),
        zone: "passes.test",
        codes: passes.codes,
    };
    assert_eq!(
        dns.blocklist(list, entry).await,
        BlocklistAnswer::Unavailable(Unusable::NoAnswer)
    );
}

/// A domain may be as long as a name can be, and the zone comes on top.
#[tokio::test]
async fn what_makes_no_name_is_not_a_silence_of_the_service() {
    let server = Nameserver::start().await;
    let (dns, alerts, _) = server.resolver();
    dns.check().await;
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}.org", "b".repeat(40));
    let long = DomainName::parse_typed(&long).expect("a domain");
    let key = "k".repeat(63);
    let dbl = moved_to("spamhaus-dbl", "passes.test");
    server.take_queries();
    for key in [None, Some(key.as_str())] {
        let answer = dns.reputation(&dbl, key, Question::Domain(&long)).await;
        let cannot_be_asked = key.is_some();
        assert_eq!(
            answer == Some(BlocklistAnswer::Unavailable(Unusable::CannotBeAsked)),
            cannot_be_asked,
            "{answer:?}"
        );
        let (names, _) = server.take_queries();
        assert_eq!(names.is_empty(), cannot_be_asked);
    }
    assert_eq!(alerts.opened(), 0);

    // The test entries fit beside the longest key.
    for service in Service::CATALOG {
        let zones = [service.zone(None), service.zone(Some(&key))];
        for zone in zones.into_iter().flatten() {
            for (_, test) in service.asked {
                for entry in [test.listed.text, test.clean.text] {
                    let asked = format!("{entry}.{zone}");
                    assert!(asked.len() <= 253, "{asked}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_lookup_is_alerted_about_by_the_name_of_the_service() {
    let server = Nameserver::start().await;
    let (dns, alerts, _) = server.resolver();
    dns.check().await;
    let service = at("passes.test");
    let ask = async |key| {
        let answer = dns.reputation(&service, key, Question::Address(PEER)).await;
        answer.expect("asked")
    };
    assert_eq!(ask(None).await, BlocklistAnswer::Listed(vec![LISTED]));
    assert_eq!(alerts.opened(), 0);

    // With the key another zone is asked, which refuses.
    let refused = ask(Some("k3y")).await;
    let BlocklistAnswer::Unavailable(Unusable::Refused(code, _)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(code, REFUSAL);
    assert!(server.times_asked("1.2.0.192.k3y.passes.test", RecordType::A) > 0);
    assert_eq!(alerts.open(), [AlertKey::blocklist_code(service.name())]);

    server.set(Mode::Failing);
    let other = Question::Address(Ipv4Addr::new(192, 0, 2, 9).into());
    let failed = dns.reputation(&service, Some("k3y"), other).await;
    assert_eq!(
        failed,
        Some(BlocklistAnswer::Unavailable(Unusable::NoAnswer))
    );
    assert!(!format!("{refused:?} {failed:?} {:?}", alerts.open()).contains("k3y"));

    let domain = DomainName::parse_typed("example.org").expect("a domain");
    let not_asked = dns
        .reputation(&service, None, Question::Domain(&domain))
        .await;
    assert_eq!(not_asked, None);
    let without_zone = Service {
        public_zone: None,
        ..service
    };
    let unkeyed = dns.reputation(&without_zone, None, Question::Address(PEER));
    assert_eq!(unkeyed.await, None);
}

/// Only the digest of a file leaves the host (story 4.4).
#[tokio::test]
async fn a_file_is_asked_about_by_its_digest_and_nothing_else_of_it_leaves() {
    const CONTENT: &[u8] = b"a contract that nobody else may read";
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    let digest = FileDigest::of(CONTENT).expect("not empty");
    let hex: String = digest
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let services = Service::CATALOG.iter().filter_map(|service| {
        let form = service.asked.iter().find_map(|(asked, _)| match asked {
            Asked::File(form) => Some(*form),
            _ => None,
        });
        Some((service.name(), form?))
    });
    for (service, form) in services {
        // Not a name just after `expired.test`: the proof that nothing is
        // there has the signature of that name, which expired.
        let service = moved_to(service, "unused.test");
        server.take_queries();
        let answer = dns
            .reputation(&service, None, Question::File(&digest))
            .await;
        assert_eq!(answer, Some(BlocklistAnswer::NotListed));

        let (names, packets) = server.take_queries();
        let zone = name("unused.test");
        let below: Vec<_> = names.iter().filter(|asked| zone.zone_of(asked)).collect();
        let Some(whole) = below.iter().max_by_key(|asked| asked.num_labels()) else {
            panic!("asked nothing");
        };
        assert!(names.iter().all(|asked| asked.zone_of(whole)), "{names:?}");
        if form == DigestForm::HexInTwoLabels {
            let expected = format!("{}.{}.unused.test", &hex[..32], &hex[32..]);
            assert_eq!(**whole, name(&expected));
        }
        for packet in packets {
            for part in CONTENT.windows(6) {
                assert!(!packet.windows(6).any(|sent| sent == part));
            }
        }
    }
}

/// Before the first check a lookup may have nobody to go to, which a test of a
/// service would take for its silence.
#[tokio::test]
async fn the_end_of_the_first_check_can_be_waited_for() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    let is_over = async |time| tokio::time::timeout(time, dns.first_check()).await.is_ok();
    let moment = std::time::Duration::from_millis(20);
    assert!(!is_over(moment).await);
    let (_, ()) = tokio::join!(dns.check(), dns.first_check());
    assert!(is_over(moment).await);
}

/// The clean entry alone tells a list that lists everything, and nothing remembered
/// answers for it.
#[tokio::test]
async fn the_clean_entry_is_asked_alone_and_each_time() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    let hijacked = TestResult::OtherCodesForClean(vec![Ipv4Addr::new(198, 51, 100, 1)]);
    for (zone, expected) in [
        ("passes.test", TestResult::Passed),
        ("everything.test", TestResult::ListsEverything),
        ("hijacked.test", hijacked),
        ("nothing.test", TestResult::Passed),
    ] {
        let service = at(zone);
        // The server found it absent a moment before.
        let clean = Question::Address(IpAddr::V4(Ipv4Addr::LOCALHOST));
        dns.reputation(&service, None, clean).await;
        let before = times_tested(&server, zone);
        for _ in 0..2 {
            let found = dns.test_reputation_clean(&service, None, Asked::Ipv4).await;
            assert_eq!(found, Some(expected.clone()), "{zone}");
        }
        let after = times_tested(&server, zone);
        assert_eq!((after[0], after[1] >= before[1] + 2), (before[0], true));
    }
    let refuses = at("refuses.test");
    let found = dns.test_reputation_clean(&refuses, None, Asked::Ipv4).await;
    assert!(matches!(found, Some(TestResult::Refused(REFUSAL, _))));
    let other = dns
        .test_reputation_clean(&refuses, None, Asked::Domain)
        .await;
    assert_eq!(other, None);
    server.set(Mode::Silent);
    let silent = at("never-asked.test");
    let found = dns.test_reputation_clean(&silent, None, Asked::Ipv4).await;
    assert_eq!(found, Some(TestResult::NoAnswer));
}

/// The listed entry and the clean one of a list at `zone`.
fn times_tested(server: &Nameserver, zone: &str) -> [usize; 2] {
    ["2.0.0.127", "1.0.0.127"]
        .map(|entry| server.times_asked(&format!("{entry}.{zone}"), RecordType::A))
}

/// A service that began to refuse, or works again, is found out at the next
/// test, whatever time its last answers were given.
#[tokio::test]
async fn each_self_test_asks_the_list_again() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    let tested = async |zone| {
        let service = at(zone);
        dns.test_reputation(&service, None, Asked::Ipv4).await
    };
    for zone in [
        "passes.test",
        "everything.test",
        "refuses.test",
        "nothing.test",
    ] {
        let first = tested(zone).await;
        let once = times_tested(&server, zone);
        assert!(once.iter().all(|times| *times > 0), "{zone}: {once:?}");
        assert_eq!(tested(zone).await, first, "{zone}");
        let twice = times_tested(&server, zone);
        assert_eq!(twice, once.map(|times| 2 * times), "{zone}");
    }
    // Lookups of the server do not answer for the list either.
    let passes = at("passes.test");
    let test_entry = Question::Address(IpAddr::V4(LISTED));
    let found = dns.reputation(&passes, None, test_entry).await;
    assert_eq!(found, Some(listed(&[LISTED])));
    server.never_answer("2.0.0.127.passes.test", RecordType::A);
    assert_eq!(tested("passes.test").await, Some(TestResult::NoAnswer));
}

/// The author of a message chooses the domains asked about: they push out
/// neither the keys nor the answers the rest of the server relies on.
#[tokio::test]
async fn lookups_in_lists_leave_the_other_answers_in_their_cache() {
    let server = Nameserver::start().await;
    let reported = Arc::new(Mutex::new(Vec::new()));
    let (dns, _, _) = server.resolver_reporting(Box::new({
        let reported = Arc::clone(&reported);
        move |bytes| reported.lock().expect("held").push(bytes)
    }));
    dns.check().await;
    let secure = async || {
        dns.lookup("secure.test", RecordType::A).await;
        server.times_asked("secure.test", RecordType::A)
    };
    let before = secure().await;
    let of_the_others = *reported.lock().expect("held").last().expect("reported");
    let list = at("insecure.test");
    // More than the whole cache of the others has room for.
    let more = DNS_CACHE_BYTES / DNS_CACHE_BYTES_PER_QUESTION * 5 / 4;
    for number in 0..u32::try_from(more).expect("small") {
        let [_, _, high, low] = number.to_be_bytes();
        let peer = Ipv4Addr::new(198, 51, high, low);
        let answer = dns.reputation(&list, None, Question::Address(peer.into()));
        assert_eq!(answer.await, Some(BlocklistAnswer::NotListed));
    }
    assert_eq!(secure().await, before);
    let highest = *reported
        .lock()
        .expect("held")
        .iter()
        .max()
        .expect("reported");
    let of_lists = highest - of_the_others;
    // The last answer is counted once it came.
    let bound = DNS_LISTS_CACHE_BYTES + 2 * DNS_CACHE_BYTES_PER_QUESTION;
    assert!(of_lists > DNS_LISTS_CACHE_BYTES / 2, "{of_lists}");
    assert!(of_lists <= bound, "{of_lists}");
}

/// Other nameservers may answer otherwise, as a resolver of one's own does where
/// a public one is refused without a word.
#[tokio::test]
async fn an_absence_is_forgotten_with_the_nameservers_that_said_it() {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    dns.check().await;
    let list = at("insecure.test");
    let ask = async || dns.reputation(&list, None, Question::Address(PEER)).await;
    assert_eq!(ask().await, Some(BlocklistAnswer::NotListed));
    let other = Nameserver::twin_of(&server).await;
    let named = std::fs::read_to_string(other.resolv_conf()).expect("read");
    server.write_resolv_conf(&named);
    dns.check().await;
    assert_eq!(ask().await, Some(BlocklistAnswer::NotListed));
    let of_peer = format!("{}.insecure.test", tabellarius_dns::reversed(PEER));
    assert!(other.times_asked(&of_peer, RecordType::A) > 0);
}

/// Neither a signed list nor one that is not is asked twice about the same
/// sender within the time its zone gives.
#[tokio::test]
async fn what_a_list_does_not_hold_is_remembered_for_the_time_of_its_zone() {
    let server = Nameserver::start().await;
    let (dns, _, clock) = server.resolver();
    dns.check().await;
    for zone in ["test", "insecure.test"] {
        let list = at(zone);
        let of_peer = format!("{}.{zone}", tabellarius_dns::reversed(PEER));
        let asked = async || {
            let answer = dns.reputation(&list, None, Question::Address(PEER)).await;
            assert_eq!(answer, Some(BlocklistAnswer::NotListed), "{zone}");
            server.times_asked(&of_peer, RecordType::A)
        };
        let once = asked().await;
        assert!(once > 0);
        assert_eq!(asked().await, once, "{zone}");
        // Another name is another question.
        let other = Question::Address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)));
        assert!(dns.reputation(&list, None, other).await.is_some());
        let of_other = format!("77.2.0.192.{zone}");
        assert!(server.times_asked(&of_other, RecordType::A) > 0);
        // The zones of the fixture give a minute.
        clock.elapse(std::time::Duration::from_secs(61));
        assert!(asked().await > once, "{zone}");
    }
}
