//! The services of the catalog, asked through a nameserver of the tests: the
//! zones are those of the fixture, never a real one.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod support;

use std::net::{IpAddr, Ipv4Addr};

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
