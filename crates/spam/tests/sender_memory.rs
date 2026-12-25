//! What a check of a sender holds in memory at most, against what is reserved for
//! it: alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

mod nameserver;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use nameserver::{Says, TXT, most_held, private_memory, resolver, text};
use tabellarius_spam::{SenderCheck, SenderChecks};
use tabellarius_types::SystemClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    DNS_ANSWER_RECORDS_MAX, SENDER_CHECK_BYTES, SENDER_CHECKS_AT_ONCE, SPF_LOOKUPS_MAX,
};
use tabellarius_types::peer::Peer;

const A: u8 = 1;
const MX: u8 = 15;

/// The zones of a stranger, one below `example.net` for each check. The first label
/// of a name says how many records led there, and the one after it what kind of
/// zone it is.
fn zone(labels: &[String], kind: u8) -> Says {
    let [first, manner, rest @ ..] = labels else {
        return Says::Absent;
    };
    let zone = format!("{manner}.{}", rest.join("."));
    let depth = first
        .strip_prefix('d')
        .and_then(|depth| depth.parse::<usize>().ok());
    // The last lookup of the check is the one that does not end.
    let end = match manner.as_str() {
        "exchangers" => format!("mx:long.{zone}"),
        _ => format!("a:silent.{zone}"),
    };
    match (first.as_str(), kind, depth) {
        ("silent", ..) => Says::Nothing,
        ("long", MX, _) => Says::ForOthers,
        ("long", ..) => Says::Nothing,
        ("many", A, _) => {
            let addresses = 0..DNS_ANSWER_RECORDS_MAX as u8;
            Says::Records(addresses.map(|last| vec![203, 0, 113, last]).collect())
        }
        (_, TXT, Some(depth)) => {
            let next = match (manner.as_str(), depth + 1 < SPF_LOOKUPS_MAX as usize) {
                ("addresses", _) => format!("a:many.{zone} {end}"),
                (_, true) => format!("include:d{}.{zone}", depth + 1),
                (_, false) => end,
            };
            let record = format!("v=spf1 {next}{}", " a".repeat(50));
            let mut records = vec![text(&record)];
            if manner == "texts" {
                records.resize(DNS_ANSWER_RECORDS_MAX, text("x"));
            }
            Says::Records(records)
        }
        _ => Says::Absent,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_holds_no_more_than_what_is_reserved() {
    let dns = resolver(Ipv4Addr::new(127, 0, 53, 62), zone).await;
    let host = DomainName::parse("mail.example.org").expect("a name");
    let begin = |checks: &SenderChecks, manner: &str, number: usize| -> SenderCheck {
        let address = Ipv4Addr::new(192, 0, 2, number as u8);
        let client = Peer::direct(IpAddr::V4(address)).original_client("h.example.org");
        let sender = format!("a@d0.{manner}.z{number}.example.net");
        checks.begin(&client, Some(&sender), &host)
    };
    let new = || SenderChecks::new(Arc::clone(&dns) as _, Arc::new(SystemClock));
    let mut under_way = Vec::new();
    let mut most = 0;
    // What the first ones take once and for all is not theirs. Each kind goes on
    // while the next is measured, which so finds no memory that was given back.
    for (kind, manner) in ["warm", "addresses", "chain", "exchangers", "texts"]
        .iter()
        .enumerate()
    {
        let checks = new();
        let before = private_memory();
        let held = most_held(Duration::from_secs(4), || {
            let numbers = 0..SENDER_CHECKS_AT_ONCE;
            under_way.extend(numbers.map(|number| begin(&checks, manner, number)));
        })
        .await;
        let each = (held - before) / SENDER_CHECKS_AT_ONCE as u64;
        println!("{manner}: {each} bytes a check, {SENDER_CHECK_BYTES} reserved");
        if kind > 0 {
            assert!(each <= SENDER_CHECK_BYTES, "{manner}: {each}");
            most = most.max(each);
        }
        if *manner == "chain" {
            // Those that wait for their turn.
            let before = private_memory();
            let held = most_held(Duration::from_millis(500), || {
                let numbers = 100..100 + SENDER_CHECKS_AT_ONCE;
                under_way.extend(numbers.map(|number| begin(&checks, manner, number)));
            })
            .await;
            let each = (held - before) / SENDER_CHECKS_AT_ONCE as u64;
            println!("one that waits: {each} bytes");
        }
    }
    // Otherwise the zones are not what they are meant to be.
    assert!(most > SENDER_CHECK_BYTES / 4, "{most}");
}
