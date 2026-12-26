//! What `mail-auth` is told of the DNS, against a nameserver on loopback.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mail_auth_tab::dns::{Answer, Record, RecordType, Resolver, ResponseCode};
use mail_auth_tab::spf::verify::SpfParameters;
use mail_auth_tab::{Limits, MessageAuthenticator, SpfResult};
use support::Nameserver;
use tabellarius_dns::{Dns, RecordType as DnsRecordType, Validation};
use tabellarius_types::limits::{
    ARC_SETS_MAX, DNS_CACHE_BYTES, DNS_CACHED_QUESTIONS_MAX, SIGNED_HEADER_BYTES_MAX,
    SPF_LOOKUPS_MAX, SPF_MX_NAMES_MAX, SPF_PTR_NAMES_MAX, SPF_VOID_LOOKUPS_MAX,
};

const LIMITS: Limits = Limits {
    spf_lookups: SPF_LOOKUPS_MAX,
    spf_void_lookups: SPF_VOID_LOOKUPS_MAX,
    spf_mx_names: SPF_MX_NAMES_MAX,
    spf_ptr_names: SPF_PTR_NAMES_MAX,
    arc_sets: ARC_SETS_MAX,
    signed_header_bytes: SIGNED_HEADER_BYTES_MAX,
};

async fn spf(dns: Arc<Dns>, client: &str, sender: &str) -> SpfResult {
    MessageAuthenticator::new(dns, 0, LIMITS)
        .verify_spf(SpfParameters::mail_from(
            client.parse().expect("an address"),
            "client.test",
            "mx.test",
            sender,
        ))
        .await
        .result()
}

async fn checked(server: &Nameserver) -> Arc<Dns> {
    let (dns, _, _) = server.resolver();
    assert_eq!(dns.check().await, Validation::Available);
    Arc::new(dns)
}

fn records(answer: Answer) -> Vec<Record> {
    match answer {
        Answer::Records { records, expires } => {
            assert_eq!(expires, None, "the caches are those of the resolver");
            records
        }
        answer => panic!("{answer:?}"),
    }
}

#[tokio::test]
async fn each_type_of_record_is_read() {
    let server = Nameserver::start().await;
    let dns = checked(&server).await;
    for (name, asked, record) in [
        (
            "mail.test.",
            RecordType::Txt,
            Record::Txt(b"v=spf1 a:host.mail.test mx -all".to_vec()),
        ),
        (
            "mail.test.",
            RecordType::Mx,
            Record::Mx {
                preference: 5,
                exchange: "mx.mail.test.".to_owned(),
            },
        ),
        (
            "mx.mail.test.",
            RecordType::A,
            Record::A([192, 0, 2, 25].into()),
        ),
        (
            "host.mail.test.",
            RecordType::Aaaa,
            Record::Aaaa("2001:db8::25".parse().expect("an address")),
        ),
        (
            "ptr.mail.test.",
            RecordType::Ptr,
            Record::Ptr("mx.mail.test.".to_owned()),
        ),
    ] {
        assert_eq!(records(dns.resolve(name, asked).await), [record]);
    }
}

#[tokio::test]
async fn an_absence_says_whether_the_name_exists_behind_an_alias_too() {
    let server = Nameserver::start().await;
    let dns = checked(&server).await;
    for (name, expected) in [
        ("absent.test.", ResponseCode::NXDomain),
        ("nowhere.test.", ResponseCode::NXDomain),
        ("away-nowhere.test.", ResponseCode::NXDomain),
        ("secure.test.", ResponseCode::NoError),
        ("alias.test.", ResponseCode::NoError),
    ] {
        let absent = Answer::Absent {
            code: expected,
            negative_ttl: None,
        };
        assert_eq!(dns.resolve(name, RecordType::Mx).await, absent, "{name}");
    }
    let long = format!("{}.test.", "a".repeat(64));
    for name in [long.as_str(), "a..test."] {
        let answer = dns.resolve(name, RecordType::A).await;
        assert_eq!(answer, Answer::InvalidName, "{name}");
    }
}

#[tokio::test]
async fn spf_is_evaluated_through_the_resolver() {
    let server = Nameserver::start().await;
    let dns = checked(&server).await;
    for (client, sender, expected) in [
        ("192.0.2.25", "a@mail.test", SpfResult::Pass),
        ("2001:db8::25", "a@mail.test", SpfResult::Pass),
        ("192.0.2.26", "a@mail.test", SpfResult::Fail),
        ("192.0.2.25", "a@absent.test", SpfResult::None),
        // Its record authorizes everybody, and nobody can tell who wrote it.
        ("192.0.2.25", "a@bogus.test", SpfResult::TempError),
        // What a relay that rewrites senders puts in a local part.
        ("192.0.2.25", "SRS0=x+y@local.mail.test", SpfResult::Pass),
    ] {
        let result = spf(Arc::clone(&dns), client, sender).await;
        assert_eq!(result, expected, "{client} {sender}");
    }
}

/// A nameserver, and a resolver that was asked about `secure.test`, with the
/// most its caches held.
async fn asked_once() -> (Nameserver, Arc<Dns>, Arc<AtomicU64>) {
    let server = Nameserver::start().await;
    let highest = Arc::new(AtomicU64::new(0));
    let (dns, _, _) = server.resolver_reporting(Box::new({
        let highest = Arc::clone(&highest);
        move |bytes| {
            highest.fetch_max(bytes, Ordering::Relaxed);
        }
    }));
    assert_eq!(dns.check().await, Validation::Available);
    dns.lookup("secure.test", DnsRecordType::A).await;
    (server, Arc::new(dns), highest)
}

/// Asks about names from the one at `number` on until a resolver with empty caches
/// took over, which asks about `secure.test` again; says how many that took.
async fn fill_from(number: usize, server: &Nameserver, dns: &Dns) -> usize {
    let times = || server.times_asked("secure.test.", DnsRecordType::A);
    let before = times();
    for asked in 0..=DNS_CACHED_QUESTIONS_MAX {
        dns.lookup("secure.test", DnsRecordType::A).await;
        if times() > before {
            return asked;
        }
        let name = format!("n{}.test", number + asked);
        dns.lookup(&name, DnsRecordType::A).await;
    }
    panic!("no resolver took over");
}

#[tokio::test]
async fn an_evaluation_outlives_the_resolver_it_started_with() {
    // Few enough that the held question has its answer in time on a machine that
    // does other things too, and more than the evaluation asks.
    const LEFT: usize = 16;
    let (server, dns, _) = asked_once().await;
    let enough = fill_from(0, &server, &dns).await;

    let (server, dns, highest) = asked_once().await;
    let times = || server.times_asked("secure.test.", DnsRecordType::A);
    let before = times();
    for number in 0..enough - LEFT {
        dns.lookup(&format!("n{number}.test"), DnsRecordType::A)
            .await;
    }
    dns.lookup("secure.test", DnsRecordType::A).await;
    assert_eq!(times(), before, "the first resolver has room left");

    let held = server.hold("mx.mail.test.", DnsRecordType::A);
    let evaluation = tokio::spawn(spf(Arc::clone(&dns), "192.0.2.25", "a@mail.test"));
    held.asked().await;
    fill_from(enough - LEFT, &server, &dns).await;
    held.release();
    assert_eq!(evaluation.await.expect("ended"), SpfResult::Pass);
    let highest = highest.load(Ordering::Relaxed);
    assert!(highest <= DNS_CACHE_BYTES, "{highest}");
}
