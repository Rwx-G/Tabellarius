//! The RFC 9989 vectors of spike S6 through DKIM, SPF then DMARC, as a
//! receiver runs them.

#![forbid(unsafe_code)]

mod vectors;

use encodify::base64;
use mail_auth_tab::{
    AuthenticatedMessage, DmarcResult, Limits, MessageAuthenticator,
    crypto::Ed25519Key,
    dkim::DkimSigner,
    dmarc::verify::DmarcParameters,
    dns::{Answer, Record, RecordType, Resolver, ResolverFuture, ResponseCode},
    headers::HeaderWriter,
    spf::verify::SpfParameters,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
};
use vectors::{CLIENT_IP, DKIM_SELECTOR, Rr, RrKind, UNALIGNED_SENDER, VECTORS, Vector};

/// The start of 2027, after the date of the signatures.
const NOW: u64 = 1_798_761_600;

const LIMITS: Limits = Limits {
    spf_lookups: 10,
    spf_void_lookups: 2,
    spf_mx_names: 10,
    spf_ptr_names: 10,
    arc_sets: 50,
    signed_header_bytes: usize::MAX,
};

/// The Ed25519 key of every signature, from a PKCS #8 v1 document (RFC 8410),
/// which carries the seed and no public key.
fn dkim_key() -> Ed25519Key {
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    pkcs8.extend_from_slice(&[0x5a; 32]);
    Ed25519Key::from_pkcs8_maybe_unchecked_der(&pkcs8).unwrap()
}

/// The zone `test.` with the records of every vector, and the TXT questions
/// asked of it.
struct Zone {
    records: Vec<(String, Record)>,
    failing: Vec<String>,
    asked: Mutex<Vec<String>>,
}

fn absolute(name: &str) -> String {
    format!("{name}.test.")
}

fn is_at_or_under(name: &str, parent: &str) -> bool {
    name.strip_suffix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

impl Zone {
    fn new() -> Self {
        let mut zone = Zone {
            records: Vec::new(),
            failing: Vec::new(),
            asked: Mutex::new(Vec::new()),
        };
        for rr in VECTORS.iter().flat_map(|vector| vector.zone) {
            zone.add(rr);
        }
        for sender in VECTORS
            .iter()
            .map(|vector| vector.mail_from)
            .chain([UNALIGNED_SENDER])
        {
            let name = format!("{sender}.");
            let has_spf = zone.records.iter().any(|(owner, record)| {
                *owner == name && matches!(record, Record::Txt(text) if text.starts_with(b"v=spf1"))
            });
            if !has_spf {
                let text = format!("v=spf1 ip4:{CLIENT_IP} -all");
                zone.records.push((name, Record::Txt(text.into_bytes())));
            }
        }
        let public_key = base64::STANDARD.encode(dkim_key().public_key());
        for signer in VECTORS.iter().filter_map(|vector| vector.dkim) {
            let name = format!("{DKIM_SELECTOR}._domainkey.{signer}.");
            if !zone.records.iter().any(|(owner, _)| *owner == name) {
                let text = format!("v=DKIM1; k=ed25519; p={public_key}");
                zone.records.push((name, Record::Txt(text.into_bytes())));
            }
        }
        zone
    }

    fn add(&mut self, rr: &Rr) {
        let name = absolute(rr.name);
        let record = match rr.kind {
            RrKind::Txt => Record::Txt(rr.data.as_bytes().to_vec()),
            RrKind::TxtStrings => {
                let strings = rr.data.split('"').skip(1).step_by(2);
                Record::Txt(strings.collect::<String>().into_bytes())
            }
            RrKind::A => Record::A(rr.data.parse::<Ipv4Addr>().unwrap()),
            RrKind::Mx => {
                let (preference, exchange) = rr.data.split_once(' ').unwrap();
                Record::Mx {
                    preference: preference.parse().unwrap(),
                    exchange: exchange.to_owned(),
                }
            }
            RrKind::ServFail => {
                self.failing.push(name);
                return;
            }
        };
        self.records.push((name, record));
    }

    fn answer(&self, name: &str, asked: RecordType) -> Answer {
        if self.failing.iter().any(|zone| is_at_or_under(name, zone)) {
            return Answer::Unavailable("server failure".to_owned());
        }
        let records: Vec<Record> = self
            .records
            .iter()
            .filter(|(owner, record)| {
                let held = match record {
                    Record::A(_) => RecordType::A,
                    Record::Aaaa(_) => RecordType::Aaaa,
                    Record::Mx { .. } => RecordType::Mx,
                    Record::Ptr(_) => RecordType::Ptr,
                    Record::Txt(_) => RecordType::Txt,
                };
                owner == name && held == asked
            })
            .map(|(_, record)| record.clone())
            .collect();
        if !records.is_empty() {
            return Answer::Records {
                records,
                expires: None,
            };
        }
        // An empty non-terminal exists (RFC 8020).
        let exists = self
            .records
            .iter()
            .any(|(owner, _)| is_at_or_under(owner, name));
        Answer::Absent {
            code: if exists {
                ResponseCode::NoError
            } else {
                ResponseCode::NXDomain
            },
            negative_ttl: None,
        }
    }
}

impl Resolver for Zone {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        if record_type == RecordType::Txt {
            self.asked.lock().unwrap().push(name.to_owned());
        }
        Box::pin(async move { self.answer(name, record_type) })
    }
}

fn message(vector: &Vector) -> Vec<u8> {
    let text = format!(
        "From: Sender <sender@{from}>\r\nTo: <rcpt@rcpt.test>\r\nSubject: Vector {name}\r\n\
         Date: Sun, 20 Dec 2026 10:00:00 +0000\r\nMessage-ID: <{name}@s6.test>\r\n\r\n\
         Vector {name}.\r\n",
        from = vector.from,
        name = vector.name,
    );
    let Some(domain) = vector.dkim else {
        return text.into_bytes();
    };
    let signature = DkimSigner::from_key(dkim_key())
        .domain(domain)
        .selector(DKIM_SELECTOR)
        .headers(["From", "To", "Subject", "Date", "Message-ID"])
        .sign(text.as_bytes())
        .unwrap();
    format!("{}{text}", signature.to_header()).into_bytes()
}

fn word(result: &DmarcResult) -> &'static str {
    match result {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    }
}

/// See `Vector::walk`.
fn author_walk(vector: &Vector, asked: &[String]) -> Vec<String> {
    let author = format!(".{}.", vector.from);
    let mut labels = usize::MAX;
    asked
        .iter()
        .take_while(|name| {
            name.strip_prefix("_dmarc.").is_some_and(|domain| {
                let count = domain.split('.').count();
                let goes_up = author.ends_with(&format!(".{domain}")) && count < labels;
                labels = count;
                goes_up
            })
        })
        .cloned()
        .collect()
}

#[tokio::test]
async fn every_vector_gives_what_rfc_9989_says() {
    let zone = Arc::new(Zone::new());
    let authenticator = MessageAuthenticator::new(zone.clone(), NOW, LIMITS);
    let client: IpAddr = CLIENT_IP.parse().unwrap();
    let mut wrong = Vec::new();
    for vector in VECTORS {
        let raw = message(vector);
        let message = AuthenticatedMessage::parse(&raw).unwrap();
        let dkim = authenticator.verify_dkim(&message).await;
        let sender = format!("bounce@{}", vector.mail_from);
        let spf = authenticator
            .verify_spf(SpfParameters::mail_from(
                client,
                "mta.other.test",
                "mx.rcpt.test",
                &sender,
            ))
            .await;
        zone.asked.lock().unwrap().clear();
        let dmarc = authenticator
            .verify_dmarc(DmarcParameters::new(
                &message,
                &dkim,
                vector.mail_from,
                &spf,
            ))
            .await;
        let walk = author_walk(vector, &zone.asked.lock().unwrap());

        let expected = &vector.expected;
        let policy = dmarc.record().map(|_| dmarc.policy().to_string());
        let record = dmarc
            .record()
            .and_then(|record| record.rua().first())
            .map(|uri| uri.uri().to_string());
        let mechanisms = [word(dmarc.spf_result()), word(dmarc.dkim_result())];
        let applied = matches!(expected.result, "pass" | "fail");
        if word(&dmarc.result()) != expected.result
            || policy.as_deref() != expected.policy
            || record.as_deref() != expected.record
            || (applied && mechanisms != [expected.spf, expected.dkim])
            || (!vector.walk.is_empty() && walk != vector.walk)
        {
            wrong.push(format!(
                "{} ({}): {} {policy:?} {record:?} {mechanisms:?} {walk:?}",
                vector.name,
                vector.rule,
                word(&dmarc.result()),
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
