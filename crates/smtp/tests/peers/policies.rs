//! What the tests of the delivery under MTA-STS and under DANE share.

use std::sync::atomic::{AtomicUsize, Ordering};

use tabellarius_queue::{
    Answer, AttemptDetail, DeliveryRecord, DeliveryStatus, OwnCause, TlsFailureKind,
};
use tabellarius_tls::TrustAnchors;

use crate::peers::{Net, Peer, address, shows};

pub const TEXT: &str = "From: shop@example.org\r\nSubject: hello\r\n\r\nhello\r\n";
/// What a server of today offers, but for TLS.
pub const MODERN: &[&str] = &["PIPELINING", "SIZE 50000000", "8BITMIME", "SMTPUTF8", "DSN"];
pub const DOMAIN: &str = "example.net";
pub const TO: &[&str] = &["user01@example.net"];
pub const FIRST: &str = "mx1.example.net";
pub const SECOND: &str = "mx2.example.net";

/// The authorities of these certificates, each of which vouches for itself.
pub async fn authorities(certificates: &[String]) -> TrustAnchors {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let number = COUNT.fetch_add(1, Ordering::Relaxed);
    let file = format!("tabellarius-smtp-ca-{}-{number}.pem", std::process::id());
    let file = std::env::temp_dir().join(file);
    std::fs::write(&file, certificates.concat()).expect("written");
    let read = TrustAnchors::read(&file).await;
    std::fs::remove_file(&file).expect("removed");
    read.expect("authorities")
}

/// A server whose certificate is as a policy asks, and that certificate.
pub fn good(host: &str) -> (Peer, String) {
    let (tls, pem) = shows(host, |_| ());
    (Peer::new(MODERN).with(tls), pem)
}

/// Gives [`DOMAIN`] these servers, in this order, each at an address of its own.
pub fn servers(net: &Net, peers: Vec<(&str, Peer)>) {
    net.mx(DOMAIN, &in_order(&peers));
    for (number, (host, peer)) in (1..).zip(peers) {
        net.a(host, &[address(number)]);
        net.peer(address(number), peer);
    }
}

/// These servers, each after the one before.
pub fn in_order<'a>(peers: &[(&'a str, Peer)]) -> Vec<(u16, &'a str)> {
    (1..).zip(peers.iter().map(|(host, _)| *host)).collect()
}

/// What decided over the last try.
pub fn answer(record: &DeliveryRecord) -> Answer {
    let answers = record.events.iter().rev();
    let mut answers = answers.filter_map(|event| event.detail.answer.clone());
    answers.next().expect("a try")
}

pub fn waits_for(record: &DeliveryRecord, cause: OwnCause) -> bool {
    record.status == DeliveryStatus::Deferred && answer(record) == Answer::Own(cause)
}

pub fn kind(detail: &AttemptDetail) -> Option<TlsFailureKind> {
    detail.failure.as_ref().map(|failure| failure.kind)
}

pub fn assert_nothing_was_sent(net: &Net, name: &str) {
    for heard in net.heard() {
        assert_eq!((heard.count("MAIL"), heard.bodies.len()), (0, 0), "{name}");
    }
}
