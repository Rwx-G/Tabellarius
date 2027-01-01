//! How mail reaches the mail servers in wide use, each with the TLS it has, by the
//! table of the end-to-end harness: directly, and behind a middlebox.

use tabellarius_queue::{DeliveryStatus, Downgrade, FallbackCause, Protection, TlsWay};

use super::sent::{A_HANDSHAKE_LATER, let_it_leave, queue, records, text_of};
use super::*;

const TABLE: &str = include_str!("../../../../../tests/e2e/tls-ways.tsv");

struct Row {
    domain: &'static str,
    ways: Vec<TlsWay>,
    protection: Protection,
}

fn rows() -> Vec<Row> {
    let lines = TABLE.lines().filter(|line| !line.starts_with('#'));
    let rows = lines.map(|line| {
        let columns: Vec<&str> = line.split('\t').collect();
        let [domain, ways, version, group] = columns[..] else {
            panic!("{line}");
        };
        let ways = ways.split(' ').map(|way| match way {
            "offered" => TlsWay::Offered,
            "classical" => TlsWay::Classical(FallbackCause::Failure),
            "plaintext" => TlsWay::Plaintext(FallbackCause::Failure),
            other => panic!("{other}"),
        });
        let protection = match (version, group) {
            ("-", "-") => Protection::Plaintext(Downgrade::NotOffered),
            (version, group) => Protection::Tls {
                version: version.to_owned(),
                group: Some(group.to_owned()),
            },
        };
        Row {
            domain,
            ways: ways.collect(),
            protection,
        }
    });
    rows.collect()
}

/// A server with TLS is there behind a middlebox too.
#[test]
fn the_table_has_each_server_with_tls_twice() {
    let rows = rows();
    let domains: Vec<&str> = rows.iter().map(|row| row.domain).collect();
    for row in &rows {
        assert!(!row.ways.is_empty(), "{}", row.domain);
        let has_tls = matches!(row.protection, Protection::Tls { .. });
        let boxed = format!("{}-boxed", row.domain);
        let is_boxed = row.domain.ends_with("-boxed");
        let is_twice = domains.contains(&boxed.as_str());
        assert_eq!(is_twice, has_tls && !is_boxed, "{}", row.domain);
    }
}

#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh tls"]
fn each_server_is_reached_as_the_table_has_it() {
    let rows = rows();
    let site = Site::new();
    let recipients: Vec<String> = rows
        .iter()
        .map(|row| format!("user01@{}.test", row.domain))
        .collect();
    queue(&site, &recipients, |number| text_of(number, 20));
    let mut server = site.serve();
    server.wait_ready();
    let_it_leave(&site);
    wait_for(A_HANDSHAKE_LATER, "every recipient has an answer", || {
        server.log().matches("delivery tried").count() >= recipients.len()
    });
    server.stop();
    for (row, (record, tried)) in rows.iter().zip(records(&site, recipients.len() as u64)) {
        let domain = row.domain;
        assert_eq!(record.status, DeliveryStatus::Delivered, "{domain}");
        let ways: Vec<TlsWay> = tried.iter().map(|detail| detail.way).collect();
        let last = tried.last().map(|detail| &detail.protection);
        assert_eq!(
            (ways, last),
            (row.ways.clone(), Some(&row.protection)),
            "{domain}"
        );
    }
}
