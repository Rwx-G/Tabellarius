//! The check of who sent a message, on a DNS and a message a stranger wrote.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use mail_auth_tab::dns::{Answer, Record, RecordType, Resolver, ResolverFuture, ResponseCode};
use tabellarius_mime::{authentication_results, fields};
use tabellarius_spam::{
    Envelope, Filter, Layers, Mail, MessageVerdict, Refusals, SenderAuthentication, SenderChecks,
    ServerRound, Session, Thresholds, TrustedForwarders,
};
use tabellarius_store::Blocking;
use tabellarius_types::ManualClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::peer::OriginalClient;

use crate::{RECEIVED_AT_UNIX_MS, imap_mail, runtime};

/// Ends the DNS and starts the message, in the bytes of an input.
const END_OF_DNS: u8 = 0;
/// The client the mail comes from, in the zone of the seeds too.
pub const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 25);
const MAIL_HOST: &str = "mail.example.com";
/// Those believed about the mail they forward.
const FORWARDERS: &str = "example.net";
/// More questions than the limits of one message let it ask: ten terms of SPF,
/// each with as many hosts of two types, for one, then the keys of its
/// signatures and seals, and the policies above its authors.
const QUESTIONS_MAX: usize = 1_000;

/// A DNS that has what the lines of a text say: a name, or `*` for any, a
/// type, and what the record holds.
struct Zone {
    lines: Vec<(String, RecordType, Vec<u8>)>,
    asked: AtomicUsize,
}

impl Zone {
    fn read(text: &[u8]) -> Self {
        let lines = text.split(|&byte| byte == b'\n').filter_map(|line| {
            let mut words = line.splitn(3, |&byte| byte == b' ');
            let name = String::from_utf8_lossy(words.next()?).to_lowercase();
            let record_type = match words.next()? {
                b"A" => RecordType::A,
                b"AAAA" => RecordType::Aaaa,
                b"MX" => RecordType::Mx,
                b"PTR" => RecordType::Ptr,
                b"TXT" => RecordType::Txt,
                _ => return None,
            };
            Some((name, record_type, words.next()?.to_vec()))
        });
        Self {
            lines: lines.collect(),
            asked: AtomicUsize::new(0),
        }
    }

    fn answer(&self, name: &str, record_type: RecordType) -> Answer {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let name = name.trim_end_matches('.').to_lowercase();
        let of_name = || {
            let lines = self.lines.iter();
            lines.filter(|(known, ..)| *known == name || known == "*")
        };
        let records = of_name()
            .filter(|(_, known, _)| *known == record_type)
            .filter_map(|(.., data)| {
                let text = String::from_utf8_lossy(data).into_owned();
                Some(match record_type {
                    RecordType::A => Record::A(text.parse().ok()?),
                    RecordType::Aaaa => Record::Aaaa(text.parse().ok()?),
                    RecordType::Mx => Record::Mx {
                        preference: 10,
                        exchange: text,
                    },
                    RecordType::Ptr => Record::Ptr(text),
                    RecordType::Txt => Record::Txt(data.clone()),
                })
            });
        let records: Vec<_> = records.collect();
        if !records.is_empty() {
            return Answer::Records {
                records,
                expires: None,
            };
        }
        Answer::Absent {
            code: match of_name().next() {
                Some(_) => ResponseCode::NoError,
                None => ResponseCode::NXDomain,
            },
            negative_ttl: None,
        }
    }
}

impl Resolver for Zone {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        Box::pin(async move { self.answer(name, record_type) })
    }
}

fn pool() -> &'static Blocking {
    static POOL: OnceLock<Blocking> = OnceLock::new();
    POOL.get_or_init(|| imap_mail::empty_store().0.blocking())
}

/// An input: what the DNS has, then the message.
pub fn input(dns: &str, message: &str) -> Vec<u8> {
    [dns.as_bytes(), &[END_OF_DNS], message.as_bytes()].concat()
}

/// The two parts of [`input`]; without a message, all of it is the DNS.
fn parts(bytes: &[u8]) -> (&[u8], &[u8]) {
    let end = bytes.iter().position(|&byte| byte == END_OF_DNS);
    end.map_or((bytes, &[]), |end| (&bytes[..end], &bytes[end + 1..]))
}

/// What the server finds of the message `start` and the rest of `bytes` make,
/// sent by `ann@example.org` on the DNS that `bytes` start with. Whatever they
/// are, the layer ends, asks no more than it may, and writes one header, which
/// reads back to its results.
pub fn judged(start: &[u8], bytes: &[u8]) -> MessageVerdict {
    let (dns, message) = parts(bytes);
    let zone = Arc::new(Zone::read(dns));
    let message = [start, message].concat();
    let clock = Arc::new(ManualClock::new(RECEIVED_AT_UNIX_MS));
    let senders = SenderChecks::new(Arc::clone(&zone) as _, clock);
    let layer = SenderAuthentication::new(senders.clone(), || {
        TrustedForwarders::parse(FORWARDERS).expect("a list")
    });
    let layers = Layers::none().then_server(ServerRound::new().with(layer));
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    let client = OriginalClient {
        address: Some(IpAddr::V4(CLIENT)),
        helo: Some("mx.example.org".to_owned()),
    };
    let mail_host = DomainName::parse(MAIL_HOST).expect("a name");
    let sender = "ann@example.org";
    let verdict = runtime().block_on(async {
        let check = senders.begin(&client, Some(sender), &mail_host);
        let envelope = Envelope {
            client,
            sender: Some(sender.to_owned()),
            recipients: vec!["user01@example.com".to_owned()],
            received_at_unix_ms: RECEIVED_AT_UNIX_MS,
            session: Some(Session {
                mail_host,
                tls_version: None,
                sender_check: Some(check),
                client_check: None,
                talked_early: false,
                greylisting: tabellarius_spam::Greylisting::default(),
            }),
            ..Envelope::default()
        };
        let read = Arc::new(tabellarius_mime::read(&message));
        let mail = Arc::new(Mail::new(message, read, Arc::new(envelope)));
        filter
            .judge_message(pool(), &mail, &[], Refusals::Made)
            .await
    });
    assert_eq!(verdict.failures, []);
    let asked = zone.asked.load(Ordering::Relaxed);
    assert!(asked <= QUESTIONS_MAX, "{asked} questions");
    let found = verdict.findings.authentication().expect("a header");
    let header: Vec<_> = fields(found.header().as_bytes()).collect();
    let [(b"Authentication-Results", value)] = header[..] else {
        panic!("{}", found.header());
    };
    let read = authentication_results(value).expect("it reads");
    assert_eq!(read.authserv_id, MAIL_HOST);
    assert_eq!(read.results, found.results());
    verdict
}

/// The first result of `method` in `verdict`.
pub fn result<'verdict>(verdict: &'verdict MessageVerdict, method: &str) -> Option<&'verdict str> {
    let found = verdict.findings.authentication()?;
    let mut results = found.results().iter();
    let result = results.find(|result| result.method == method)?;
    Some(&result.result)
}
