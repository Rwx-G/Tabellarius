//! A nameserver of text records without signatures, for the tests of what asks
//! them: on an address of the loopback network, on the port of the DNS.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tabellarius_dns::{Dns, Settings, TrustAnchor, Validation};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::NoAlerts;
use tokio::net::UdpSocket;

/// The bytes of a DNS header.
const HEADER: usize = 12;
/// The type of a text record, in the class of the Internet.
const TEXT: [u8; 4] = [0, 16, 0, 1];
/// The longest string of a text record.
const STRING_MAX: usize = 255;

/// The resolver of a host whose only nameserver is `address`. The nameserver
/// takes `time` for each answer: the text `text_of` has for the name in lower
/// case, or that there is no such name. It ends with the runtime. The
/// configuration of the host is written in `directory`.
pub async fn resolver_of(
    directory: &Path,
    address: Ipv4Addr,
    time: Duration,
    text_of: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
) -> Dns {
    let socket = Arc::new(UdpSocket::bind((address, 53)).await.expect("bound"));
    let text_of = Arc::new(text_of);
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let query = buffer[..length].to_vec();
            let (socket, text_of) = (Arc::clone(&socket), Arc::clone(&text_of));
            tokio::spawn(async move {
                tokio::time::sleep(time).await;
                let answer = answer(&query, &*text_of);
                let _ = socket.send_to(&answer, peer).await;
            });
        }
    });
    let resolv_conf: PathBuf = directory.join("resolv.conf");
    std::fs::write(&resolv_conf, format!("nameserver {address}\n")).expect("written");
    let dns = Dns::new(Settings {
        resolv_conf,
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| {}),
    });
    // It answers nothing before. The nameserver has no signature to check.
    let validation = dns.check().await;
    assert!(matches!(validation, Validation::Unavailable { .. }));
    dns
}

/// The answer to `query`, which has one question.
fn answer(query: &[u8], text_of: &dyn Fn(&str) -> Option<String>) -> Vec<u8> {
    let mut labels = Vec::new();
    let mut at = HEADER;
    while query[at] > 0 {
        let end = at + 1 + usize::from(query[at]);
        labels.push(String::from_utf8_lossy(&query[at + 1..end]).to_lowercase());
        at = end;
    }
    let (kind, end) = (&query[at + 1..at + 5], at + 5);
    let found = text_of(&labels.join("."));
    let text = found.as_deref().filter(|_| kind == TEXT);
    let mut answer = query[..end].to_vec();
    // An answer, with recursion, to one question, and nothing more.
    answer[2] |= 0x80;
    answer[3] = 0x80 | if found.is_some() { 0 } else { 3 };
    answer[4..HEADER].copy_from_slice(&[0, 1, 0, u8::from(text.is_some()), 0, 0, 0, 0]);
    if let Some(text) = text {
        // The name of the question, kept for five minutes.
        answer.extend_from_slice(&[0xc0, HEADER as u8]);
        answer.extend_from_slice(&TEXT);
        answer.extend_from_slice(&300_u32.to_be_bytes());
        let strings: Vec<u8> = text
            .as_bytes()
            .chunks(STRING_MAX)
            .flat_map(|string| [&[string.len() as u8], string].concat())
            .collect();
        answer.extend_from_slice(&(strings.len() as u16).to_be_bytes());
        answer.extend_from_slice(&strings);
    }
    answer
}
