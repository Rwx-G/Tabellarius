//! The TLSA records of a host, against a nameserver on loopback (story 5.7a):
//! which count, at which name, and what is asked to find out.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod support;

use support::{Mode, Nameserver, tlsa};
use tabellarius_dns::{Dane, Dns, RecordType, TlsaRecords, Undecided, Validation};

/// The record `number`, at the base domain `base`.
fn applies(base: &str, number: u8) -> Result<Dane, Undecided> {
    Ok(Dane::Applies(TlsaRecords {
        base: base.to_owned(),
        records: vec![tlsa(number)],
    }))
}

const NONE: Result<Dane, Undecided> = Ok(Dane::DoesNotApply);

fn is_unavailable(found: &Result<Dane, Undecided>) -> bool {
    matches!(found, Err(Undecided::Unavailable { .. }))
}

async fn started() -> (Nameserver, Dns) {
    let server = Nameserver::start().await;
    let (dns, _, _) = server.resolver();
    assert_eq!(dns.check().await, Validation::Available);
    (server, dns)
}

/// How many times the TLSA records of `host` were asked for.
fn asked(server: &Nameserver, host: &str) -> usize {
    server.times_asked(&format!("_25._tcp.{host}"), RecordType::TLSA)
}

#[tokio::test]
async fn the_records_that_count_are_those_of_a_signed_host_or_of_the_end_of_its_aliases() {
    for (host, expected, asked_too, not_asked) in [
        ("mx.dane.test", applies("mx.dane.test", 1), "", ""),
        ("MX.dane.test.", applies("mx.dane.test", 1), "", ""),
        // A wildcard stands for every port of it.
        ("any.dane.test", applies("any.dane.test", 11), "", ""),
        // Signed, without records.
        ("secure.test", NONE, "secure.test", ""),
        // An alias in a signed zone: its end first, then itself.
        (
            "both.dane.test",
            applies("mx.dane.test", 1),
            "mx.dane.test",
            "both.dane.test",
        ),
        (
            "own.dane.test",
            applies("own.dane.test", 3),
            "bare.dane.test",
            "",
        ),
        // The name in between has records, which nobody looks at.
        ("far.dane.test", NONE, "far.dane.test", "middle.dane.test"),
        // A signed alias to an unsigned zone, which has records too.
        (
            "away.dane.test",
            applies("away.dane.test", 5),
            "",
            "www.insecure.test",
        ),
        // One that comes back from there: its end is signed, not the way.
        (
            "back.dane.test",
            applies("back.dane.test", 6),
            "",
            "mx.dane.test",
        ),
        ("back.insecure.test", NONE, "", "mx.dane.test"),
        // One to an unsigned end without an address, which anybody can forge.
        (
            "gone.dane.test",
            applies("gone.dane.test", 10),
            "",
            "absent.insecure.test",
        ),
        // Unsigned hosts, one of them an alias of a signed one.
        ("www.insecure.test", NONE, "", "www.insecure.test"),
        ("alias.insecure.test", NONE, "", "alias.insecure.test"),
        ("absent.insecure.test", NONE, "", "absent.insecure.test"),
        // The TLSA name is an alias: the base domain stays.
        ("shared.dane.test", applies("shared.dane.test", 7), "", ""),
        ("leased.dane.test", NONE, "leased.dane.test", ""),
    ] {
        // What another host left in the caches is not asked for again.
        let (server, dns) = started().await;
        assert_eq!(dns.dane(host, 25).await, expected, "{host}");
        if !asked_too.is_empty() {
            assert!(asked(&server, asked_too) > 0, "{host}: {asked_too}");
        }
        if !not_asked.is_empty() {
            assert_eq!(asked(&server, not_asked), 0, "{host}: {not_asked}");
        }
    }
    let (_server, dns) = started().await;
    assert_eq!(
        dns.dane("mx.dane.test", 465).await,
        applies("mx.dane.test", 8)
    );
}

#[tokio::test]
async fn an_alias_answered_alone_leads_to_the_same_records() {
    let (server, dns) = started().await;
    server.set(Mode::LinkByLink);
    assert_eq!(
        dns.dane("mx.dane.test", 25).await,
        applies("mx.dane.test", 1)
    );
    assert_eq!(
        dns.dane("both.dane.test", 25).await,
        applies("mx.dane.test", 1)
    );
    assert_eq!(asked(&server, "both.dane.test"), 0);
}

#[tokio::test]
async fn a_lookup_that_fails_is_not_an_absence() {
    let (server, dns) = started().await;
    for host in ["broken.dane.test", "www.bogus.test"] {
        assert_eq!(dns.dane(host, 25).await, Err(Undecided::Bogus), "{host}");
    }
    assert_eq!(asked(&server, "www.bogus.test"), 0);
    // A referral in the place of an answer, whose proof is about another name.
    let lost = dns.dane("lost.dane.test", 25).await;
    assert_eq!(lost, Err(Undecided::Bogus));

    // The host has records, which do not make up for those of its end.
    server.never_answer("_25._tcp.mx.dane.test", RecordType::TLSA);
    let silent = dns.dane("both.dane.test", 25).await;
    assert!(is_unavailable(&silent), "{silent:?}");
    assert_eq!(asked(&server, "both.dane.test"), 0);

    // Its addresses are known by now.
    server.set(Mode::Failing);
    let failing = dns.dane("both.dane.test", 465).await;
    assert!(is_unavailable(&failing), "{failing:?}");
    let not_a_name = dns.dane("not a..name", 25).await;
    assert!(is_unavailable(&not_a_name), "{not_a_name:?}");
}

#[tokio::test]
async fn one_family_of_addresses_is_enough_to_tell() {
    let (server, dns) = started().await;
    server.never_answer("mx.dane.test", RecordType::A);
    assert_eq!(
        dns.dane("mx.dane.test", 25).await,
        applies("mx.dane.test", 1)
    );
    server.never_answer("www.insecure.test", RecordType::AAAA);
    assert_eq!(dns.dane("www.insecure.test", 25).await, NONE);

    // An absence that is not authenticated tells nothing of the other family.
    for host in ["absent.costly.test", "unproven.dane.test"] {
        server.never_answer(host, RecordType::A);
        let silent = dns.dane(host, 25).await;
        assert!(is_unavailable(&silent), "{host}: {silent:?}");
    }

    server.never_answer("bare.dane.test", RecordType::A);
    server.never_answer("bare.dane.test", RecordType::AAAA);
    let silent = dns.dane("bare.dane.test", 25).await;
    assert!(is_unavailable(&silent), "{silent:?}");
}

#[tokio::test]
async fn dane_applies_to_no_host_while_validation_is_unavailable() {
    let (server, dns) = started().await;
    server.set(Mode::Stripping);
    assert!(matches!(dns.check().await, Validation::Unavailable { .. }));
    for host in ["mx.dane.test", "both.dane.test", "www.bogus.test"] {
        assert_eq!(dns.dane(host, 25).await, NONE, "{host}");
        assert_eq!(asked(&server, host), 0, "{host}");
    }
}

#[tokio::test]
async fn a_host_whose_name_leaves_no_room_for_the_records_has_none() {
    let (_server, dns) = started().await;
    let label = "a".repeat(60);
    let host = format!("{label}.{label}.{label}.{label}.test");
    assert_eq!(dns.dane(&host, 25).await, NONE);
}
