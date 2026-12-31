//! The resolver against the zones of the end-to-end harness, which Knot
//! signs and serves.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_dns::{
    Absence, Answer, BlocklistAnswer, Dane, Dns, Found, Question, RData, RecordType, Settings,
    TestResult, TlsaRecords, TrustAnchor, Undecided, Validation, rdata,
};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::{Alert, RecordingAlerts};
use tabellarius_types::egress::reputation::Service;

/// The file with the DNSKEY records of `test.`.
const ANCHOR: &str = "TABELLARIUS_SIGNED_ZONE_ANCHOR";
/// The `resolv.conf` naming its nameserver.
const RESOLV_CONF: &str = "TABELLARIUS_SIGNED_ZONE_RESOLV_CONF";

fn path_in(variable: &str) -> PathBuf {
    let path = std::env::var_os(variable);
    path.unwrap_or_else(|| panic!("{variable} is not set: run sh tests/e2e/run.sh dns"))
        .into()
}

#[tokio::test]
#[ignore = "asks the nameserver of the harness: sh tests/e2e/run.sh dns"]
async fn the_signed_zones_are_told_apart() {
    let alerts = Arc::new(RecordingAlerts::default());
    let dns = Dns::new(Settings {
        resolv_conf: path_in(RESOLV_CONF),
        trust_anchor: TrustAnchor::read(&path_in(ANCHOR)).expect("the anchor"),
        alerts: Arc::clone(&alerts) as _,
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| {}),
    });
    assert_eq!(dns.check().await, Validation::Available);
    assert_eq!(alerts.raised(), []);

    let address = |last| Found::Records(vec![RData::A(rdata::A(Ipv4Addr::new(192, 0, 2, last)))]);
    let absent = Found::Absent(Absence::Name);
    for (name, expected) in [
        ("secure.test", Answer::Secure(address(10))),
        ("www.insecure.test", Answer::Insecure(address(20))),
        ("www.bogus.test", Answer::Bogus),
        ("absent.test", Answer::Secure(absent.clone())),
        ("moved.test", Answer::Secure(absent.clone())),
        ("www.former.test", Answer::Secure(address(40))),
        ("absent.insecure.test", Answer::Insecure(absent)),
    ] {
        let answer = dns.lookup(name, RecordType::A).await;
        println!("{name}: {answer:?}");
        assert_eq!(answer, expected, "{name}");
    }

    let records = Dane::Applies(TlsaRecords {
        base: "dane-host.test".to_owned(),
        records: vec![rdata::TLSA::new(3.into(), 1.into(), 1.into(), vec![1; 32])],
    });
    for (host, expected) in [
        ("dane.test", Ok(records.clone())),
        ("dane-host.test", Ok(records)),
        ("secure.test", Ok(Dane::DoesNotApply)),
        ("www.insecure.test", Ok(Dane::DoesNotApply)),
        ("dane-bogus.test", Err(Undecided::Bogus)),
        ("www.bogus.test", Err(Undecided::Bogus)),
        // Asked directly, Knot refers to others, which proves nothing.
        ("dane-lost.test", Err(Undecided::Bogus)),
    ] {
        let found = dns.dane(host, 25).await;
        println!("{host}: {found:?}");
        assert_eq!(found, expected, "{host}");
    }
}

/// The services of the catalog as the harness stands in for them. Validation
/// would ask about the zones above theirs, which its nameserver refuses, so
/// they are asked as by a server there: the check of the root keys fails, and
/// names are resolved without validation.
#[tokio::test]
#[ignore = "asks the nameserver of the harness: sh tests/e2e/run.sh dns"]
async fn the_reputation_services_of_the_harness_are_told_apart() {
    let alerts = Arc::new(RecordingAlerts::default());
    let dns = Dns::new(Settings {
        resolv_conf: path_in(RESOLV_CONF),
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::clone(&alerts) as _,
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| {}),
    });
    let validation = dns.check().await;
    assert!(
        matches!(validation, Validation::Unavailable { .. }),
        "{validation:?}"
    );
    let service = |name| Service::named(name).expect("in the catalog");
    let test = async |name| {
        let service = service(name);
        let mut results = Vec::new();
        for (asked, _) in service.asked {
            let result = dns.test_reputation(service, None, *asked).await;
            results.push(result.expect("it has a zone for anybody"));
        }
        println!("{name}: {results:?}");
        results
    };
    for result in test("spamhaus-zen").await {
        assert_eq!(result, TestResult::Passed);
    }
    for result in test("spamhaus-dbl").await {
        assert!(matches!(result, TestResult::Refused(..)), "{result:?}");
    }
    for result in test("spamcop").await {
        assert_eq!(result, TestResult::TestEntryNotListed);
    }

    let ask = async |last| {
        let address = Ipv4Addr::new(192, 0, 2, last).into();
        let zen = service("spamhaus-zen");
        dns.reputation(zen, None, Question::Address(address)).await
    };
    let listed = BlocklistAnswer::Listed(vec![Ipv4Addr::new(127, 0, 0, 4)]);
    assert_eq!(ask(26).await, Some(listed));
    assert_eq!(ask(27).await, Some(BlocklistAnswer::NotListed));
    let raised = alerts.raised();
    assert!(
        matches!(raised[..], [Alert::DnsValidationUnavailable { .. }]),
        "{raised:?}"
    );
}
