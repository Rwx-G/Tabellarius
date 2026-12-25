//! Answers over TCP whose size a stranger chose, through the resolver.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::Arc;

use tabellarius_dns::{Answer, Dns, Found, RecordType, Settings, TrustAnchor};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::limits::{DNS_ANSWER_MAX_BYTES, DNS_ANSWER_RECORDS_MAX};

const NAMESERVER: (Ipv4Addr, u16) = (Ipv4Addr::new(127, 0, 53, 64), 53);

struct NoAlerts;

impl AlertSink for NoAlerts {
    fn raise(&self, _: Alert) {}

    fn clear(&self, _: &AlertKey) {}
}

/// The question of `query`, answered over TCP with as many texts as its first label
/// says, each of as many strings as the second and as many bytes in each as the
/// third.
fn answer(query: &[u8], is_tcp: bool) -> Vec<u8> {
    let (mut numbers, mut at) = (Vec::new(), 12);
    while query[at] != 0 {
        let end = at + 1 + usize::from(query[at]);
        let label = String::from_utf8_lossy(&query[at + 1..end]);
        numbers.extend(label.parse::<usize>());
        at = end;
    }
    let mut answer = query[..at + 5].to_vec();
    answer[2] |= 0x80;
    answer[3] = 0x80;
    answer[6..12].fill(0);
    let [records, strings, bytes] = numbers[..] else {
        return answer;
    };
    if !is_tcp {
        answer[2] |= 2;
        return answer;
    }
    answer[6..8].copy_from_slice(&(records as u16).to_be_bytes());
    let data = [&[bytes as u8][..], &b"x".repeat(bytes)]
        .concat()
        .repeat(strings);
    let length = (data.len() as u16).to_be_bytes();
    let record = [&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0], &length[..], &data].concat();
    [answer, record.repeat(records)].concat()
}

fn serve() {
    let socket = UdpSocket::bind(NAMESERVER).expect("bound");
    std::thread::spawn(move || {
        let mut query = [0; 4096];
        while let Ok((length, peer)) = socket.recv_from(&mut query) {
            let _ = socket.send_to(&answer(&query[..length], false), peer);
        }
    });
    let listener = TcpListener::bind(NAMESERVER).expect("bound");
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            std::thread::spawn(move || {
                let mut length = [0; 2];
                while stream.read_exact(&mut length).is_ok() {
                    let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut query).is_err() {
                        return;
                    }
                    let answer = answer(&query, true);
                    let length = (answer.len() as u16).to_be_bytes();
                    let _ = stream.write_all(&[&length, &answer[..]].concat());
                }
            });
        }
    });
}

#[tokio::test]
async fn an_answer_that_is_too_long_is_none_and_costs_no_other() {
    serve();
    let name = format!("tabellarius-answer-sizes-{}.conf", std::process::id());
    let resolv_conf = std::env::temp_dir().join(name);
    std::fs::write(&resolv_conf, format!("nameserver {}\n", NAMESERVER.0)).expect("written");
    let dns = Arc::new(Dns::new(Settings {
        resolv_conf,
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| ()),
    }));
    dns.check().await;
    let most = DNS_ANSWER_RECORDS_MAX;
    // A string has its length before it, and a record a dozen bytes more.
    let whole = DNS_ANSWER_MAX_BYTES / 256;
    let asked = [
        ([most, 1, 100], true),
        ([most + 1, 1, 1], false),
        ([1, whole - 1, 255], true),
        ([1, whole, 255], false),
        ([1, 65_000 / 256, 255], false),
        ([2, 150, 1], true),
        ([1, 2_000, 1], false),
        ([1, 1, 1], true),
    ];
    // All at once, over the same connections.
    let mut lookups = tokio::task::JoinSet::new();
    for (numbers, is_answered) in asked {
        let dns = Arc::clone(&dns);
        lookups.spawn(async move {
            let [records, strings, bytes] = numbers;
            let name = format!("{records}.{strings}.{bytes}.example.com");
            match dns.lookup(&name, RecordType::TXT).await {
                Answer::Insecure(Found::Records(found)) => {
                    assert!(is_answered && found.len() == records, "{name}");
                }
                Answer::Unavailable { .. } => assert!(!is_answered, "{name}"),
                other => panic!("{name}: {other:?}"),
            }
        });
    }
    while let Some(ended) = lookups.join_next().await {
        ended.expect("as it should be");
    }
}
