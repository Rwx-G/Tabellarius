//! A peer that says what it is told to, and a server that has a few
//! addresses. Shared by the tests of `crates/smtp` and by a fuzz target of
//! `fuzz/`.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tabellarius_directory::{AccountState, Recipient, Recipients, Resolution, Step};
use tabellarius_smtp::{Deliver, Envelope, Event, Message, Outcome, Server, Site, serve};
use tabellarius_store::Spool;
use tabellarius_types::ManualClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

pub const MAIL_HOST: &str = "mail.example.org";
pub const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
/// 2026-12-06 00:00:00 UTC.
pub const NOW_UNIX_MS: i64 = 1_796_515_200_000;
/// The largest message a [`Stage`] takes, unless told otherwise.
pub const MAX_SIZE: usize = 1_000;
/// What stands for the id of a message where two sessions are compared.
const SOME_ID: &str = "<id>";

/// Sessions, each with what it is about: the replies to them do not depend
/// on how they are cut.
pub const DIALOGUES: &[(&str, &str)] = &[
    (
        "data",
        "EHLO client.example.net\r\nMAIL FROM:<sender@example.net> SIZE=20 BODY=8BITMIME\r\n\
         RCPT TO:<user01@example.org>\r\nDATA\r\nSubject: a\r\n\r\n..dot\r\n.\r\nQUIT\r\n",
    ),
    (
        "bdat",
        "EHLO client.example.net\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n\
         BDAT 10\r\nSubject: aBDAT 0\r\nBDAT 7\r\n\r\n\r\nabcBDAT 0 LAST\r\nQUIT\r\n",
    ),
    (
        "several-messages",
        "HELO client\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n\
         MAIL FROM:<>\r\nRCPT TO:<user02@example.org>\r\nBDAT 3 LAST\r\na\r\nNOOP\r\n",
    ),
    (
        "out-of-order",
        "MAIL FROM:<>\r\nEHLO a b\r\nRCPT TO:<user01@example.org>\r\nDATA\r\nBDAT 6\r\nQUIT\r\n\
         MAIL FROM:<>\r\nMAIL FROM:<>\r\nBDAT 6 LAST\r\nRSET\r\n\
         RCPT TO:<user01@example.org>\r\nBDAT 2\r\n\r\nDATA\r\nRCPT TO:<user02@example.org>\r\n\
         BDAT 0 LAST\r\nWHAT\r\nSTARTTLS\r\nVRFY user01\r\nEXPN team\r\nQUIT\r\n",
    ),
    (
        "refused-recipients",
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<a@elsewhere.example>\r\nRCPT TO:<b@example.org>\r\n\
         RCPT TO:<closed@example.org>\r\nRCPT TO:<team@example.org>\r\nDATA\r\nBDAT 3 LAST\r\n\
         abcNOOP\r\n",
    ),
    (
        "malformed-message",
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\na\nb\r\n.\r\n\
         MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nBDAT 2\r\na\nBDAT 2 LAST\r\nbcNOOP\r\n",
    ),
    (
        "smuggled",
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\na\n.\nMAIL FROM:<>\r\n\
         \r\n.\r\nNOOP\nQUIT\r\nNOOP\r\n",
    ),
    (
        "smtputf8",
        "EHLO a\r\nMAIL FROM:<caf\u{e9}@example.net>\r\n\
         MAIL FROM:<caf\u{e9}@example.net> SMTPUTF8 RET=HDRS ENVID=a+20b\r\n\
         RCPT TO:<user01@caf\u{e9}.example> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;a@example.net\r\n\
         DATA\r\ncaf\u{e9}\r\n.\r\n",
    ),
    (
        "parameters",
        "EHLO a\r\nMAIL FROM:<> BODY=BINARYMIME\r\nMAIL FROM:<> SIZE=1001\r\nMAIL FROM:<> X=1\r\n\
         MAIL FROM:<> REQUIRETLS\r\nMAIL FROM:<> SIZE=1000\r\nMAIL FROM:<a\r\n\
         RCPT TO:<user01@example.org> X=1\r\nRCPT TO:<a b>\r\nBDAT x\r\nNOOP\r\n",
    ),
];

/// The account `number`.
pub fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not 0"))
}

/// What leads to the accounts `numbers`, all of them in `state`.
pub fn found(numbers: &[u64], state: AccountState, tag: Option<&str>) -> Resolution {
    let recipient = |&number| Recipient {
        id: account(number),
        state,
    };
    Resolution::Found(Recipients {
        step: Step::Account,
        tag: tag.map(str::to_owned),
        accounts: numbers.iter().map(recipient).collect(),
    })
}

type Resolve = Box<dyn Fn(&str, Option<&str>) -> Resolution + Send + Sync>;

/// The addresses of a server, and what its sessions counted.
pub struct FakeSite {
    /// What each address leads to, by its local part without quotes, then
    /// its domain; the `postmaster` of the server has none.
    pub addresses: Mutex<BTreeMap<(String, Option<String>), Resolution>>,
    /// Answers in place of `addresses`, once given.
    resolve: Mutex<Option<Resolve>>,
    pub max_message_size: Mutex<usize>,
    pub events: Mutex<Vec<Event>>,
    /// Has every call panic, once `true`.
    pub is_broken: AtomicBool,
}

impl FakeSite {
    fn new() -> Self {
        let closed = found(&[3], AccountState::Closed, None);
        let found = |numbers, tag| found(numbers, AccountState::Active, tag);
        let addresses = [
            ("user01", "example.org", found(&[1], None)),
            ("user 01", "example.org", found(&[1], None)),
            ("user01+Shop", "example.org", found(&[1], Some("Shop"))),
            ("user01", "caf\u{e9}.example", found(&[1], None)),
            ("user02", "example.org", found(&[2], None)),
            ("info", "example.org", found(&[2], None)),
            ("team", "example.org", found(&[1, 2], None)),
            ("closed", "example.org", closed),
            ("abuse", "example.org", Resolution::NoPostmaster),
        ];
        let addresses = addresses.into_iter().map(|(local_part, domain, found)| {
            ((local_part.to_owned(), Some(domain.to_owned())), found)
        });
        Self {
            addresses: Mutex::new(addresses.collect()),
            resolve: Mutex::new(None),
            max_message_size: Mutex::new(MAX_SIZE),
            events: Mutex::new(Vec::new()),
            is_broken: AtomicBool::new(false),
        }
    }

    fn check(&self) {
        assert!(!self.is_broken.load(Ordering::Relaxed), "a broken site");
    }

    pub fn set(&self, local_part: &str, domain: Option<&str>, found: Resolution) {
        let address = (local_part.to_owned(), domain.map(str::to_owned));
        self.addresses.lock().unwrap().insert(address, found);
    }
}

impl Site for FakeSite {
    fn mail_host(&self) -> DomainName {
        self.check();
        DomainName::parse(MAIL_HOST).expect("a domain name")
    }

    fn resolve(&self, local_part: &str, domain: Option<&str>) -> Resolution {
        self.check();
        if let Some(resolve) = &*self.resolve.lock().unwrap() {
            return resolve(local_part, domain);
        }
        let addresses = self.addresses.lock().unwrap();
        let domain = domain.map(str::to_lowercase);
        let is_hosted = addresses.keys().any(|(_, hosted)| *hosted == domain);
        let address = (local_part.trim_matches('"').to_owned(), domain);
        match addresses.get(&address) {
            Some(found) => found.clone(),
            None if address.1.is_none() => Resolution::NoPostmaster,
            None if is_hosted => Resolution::Unknown,
            None => Resolution::NotLocal,
        }
    }

    fn max_message_size(&self) -> usize {
        self.check();
        *self.max_message_size.lock().unwrap()
    }

    fn peer_pseudonym(&self, _: IpAddr) -> String {
        self.check();
        "peer-pseudonym".to_owned()
    }

    fn account_pseudonym(&self, _: AccountId) -> String {
        self.check();
        "account-pseudonym".to_owned()
    }

    fn count(&self, event: Event) {
        self.check();
        self.events.lock().unwrap().push(event);
    }
}

/// A message as the delivery got it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivered {
    pub id: String,
    pub received_at_unix_ms: i64,
    pub received: [String; 3],
    pub envelope: Envelope,
    pub text: Vec<u8>,
}

type Answer = Arc<dyn Fn(&Message) -> Outcome + Send + Sync>;

/// A delivery that keeps in memory what it is told to store.
pub struct FakeDelivery {
    pub delivered: Mutex<Vec<Delivered>>,
    /// What it answers, before the message is read.
    pub answer: Mutex<Answer>,
    /// Holds each delivery back until it is cancelled.
    pub gate: Mutex<Option<CancellationToken>>,
    /// How many deliveries came to the gate.
    pub waiting: AtomicUsize,
}

impl Deliver for FakeDelivery {
    fn deliver(&self, message: Message) -> Pin<Box<dyn Future<Output = Outcome> + Send + '_>> {
        Box::pin(async move {
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                self.waiting.fetch_add(1, Ordering::Relaxed);
                gate.cancelled().await;
            }
            let answer = self.answer.lock().unwrap().clone();
            let outcome = answer(&message);
            if outcome != Outcome::Stored {
                return outcome;
            }
            let mut text = Vec::new();
            if message.text.reader().read_to_end(&mut text).is_err() {
                return Outcome::Temporary;
            }
            assert_eq!(text.len(), message.text.size());
            self.delivered.lock().unwrap().push(Delivered {
                id: message.id,
                received_at_unix_ms: message.received_at_unix_ms,
                received: message.received,
                envelope: message.envelope,
                text,
            });
            Outcome::Stored
        })
    }
}

/// What a peer heard of a session, and what the session left.
#[derive(Debug, PartialEq, Eq)]
pub struct Heard {
    /// The lines of the replies, without their CRLF, and with ids masked.
    pub lines: Vec<String>,
    /// The messages stored, with ids masked.
    pub delivered: Vec<Delivered>,
    /// What was counted.
    pub events: Vec<Event>,
}

impl Heard {
    /// The code each reply starts with, and its enhanced one if it has one.
    pub fn codes(&self) -> Vec<String> {
        let replies = self.lines.iter().filter(|line| &line[3..4] == " ");
        replies
            .map(|line| {
                let mut words = line.split(' ');
                let code = words.next().expect("a code");
                match words.next() {
                    Some(word) if word.split('.').all(|part| part.parse::<u16>().is_ok()) => {
                        format!("{code} {word}")
                    }
                    _ => code.to_owned(),
                }
            })
            .collect()
    }
}

/// A server and what is around it.
pub struct Stage {
    pub site: Arc<FakeSite>,
    pub delivery: Arc<FakeDelivery>,
    pub clock: Arc<ManualClock>,
    pub server: Arc<Server>,
    pub goodbye: CancellationToken,
}

impl Stage {
    pub fn new(spool: Spool) -> Self {
        let site = Arc::new(FakeSite::new());
        let delivery = Arc::new(FakeDelivery {
            delivered: Mutex::new(Vec::new()),
            answer: Mutex::new(Arc::new(|_| Outcome::Stored)),
            gate: Mutex::new(None),
            waiting: AtomicUsize::new(0),
        });
        let clock = Arc::new(ManualClock::new(NOW_UNIX_MS));
        let server = Arc::new(Server {
            site: site.clone(),
            delivery: delivery.clone(),
            spool,
            clock: clock.clone(),
        });
        Self {
            site,
            delivery,
            clock,
            server,
            goodbye: CancellationToken::new(),
        }
    }

    pub fn answer_with(&self, answer: impl Fn(&Message) -> Outcome + Send + Sync + 'static) {
        *self.delivery.answer.lock().unwrap() = Arc::new(answer);
    }

    /// Has recipients resolved by `resolve`.
    pub fn resolve_with(
        &self,
        resolve: impl Fn(&str, Option<&str>) -> Resolution + Send + Sync + 'static,
    ) {
        *self.site.resolve.lock().unwrap() = Some(Box::new(resolve));
    }

    /// The session of `peer` over `stream`.
    pub async fn serve(&self, stream: impl AsyncRead + AsyncWrite + Unpin, peer: IpAddr) {
        serve(stream, peer, self.server.clone(), self.goodbye.clone()).await;
    }

    /// Has a session with a peer that sends `reads` and leaves, or stays
    /// without a word if `stays`. Takes what the stage gathered.
    pub async fn hear(&self, reads: &[&[u8]], stays: bool) -> Heard {
        let script = Script::new(reads, stays);
        let writes = script.writes.clone();
        self.serve(script, PEER).await;
        let written = writes.lock().unwrap().concat();
        self.gather(written)
    }

    /// The same for a peer that sends `stream` at once and leaves.
    pub async fn say(&self, stream: &str) -> Heard {
        self.hear(&[stream.as_bytes()], false).await
    }

    fn gather(&self, written: Vec<u8>) -> Heard {
        let written = String::from_utf8(written).expect("replies are text");
        let mut delivered = std::mem::take(&mut *self.delivery.delivered.lock().unwrap());
        let mut lines: Vec<_> = written.split("\r\n").map(str::to_owned).collect();
        assert_eq!(lines.pop().as_deref(), Some(""), "a reply is cut");
        for message in &mut delivered {
            for line in lines.iter_mut().chain(&mut message.received) {
                *line = line.replace(&message.id, SOME_ID);
            }
            message.id = SOME_ID.to_owned();
        }
        Heard {
            lines,
            delivered,
            events: std::mem::take(&mut *self.site.events.lock().unwrap()),
        }
    }

    /// Fails unless the session `stream` is the same whole and as `reads`,
    /// and one no peer can take advantage of.
    pub async fn assert_sound(&self, stream: &[u8], reads: &[&[u8]]) -> Heard {
        let heard = self.hear(&[stream], false).await;
        let shown = stream.escape_ascii();
        assert_eq!(self.hear(reads, false).await, heard, "{shown}");
        assert!(!heard.events.contains(&Event::SessionPanicked), "{shown}");
        for line in &heard.lines {
            assert!(line.len() <= 510, "{line}");
            assert!(line.bytes().all(|byte| (b' '..=b'~').contains(&byte)));
            let is_reply = matches!(
                line.as_bytes(),
                [b'2'..=b'5', b'0'..=b'9', b'0'..=b'9', b' ' | b'-', ..]
            );
            assert!(is_reply, "{line}");
        }
        let acknowledged = heard.lines.iter().filter(|line| line.contains(SOME_ID));
        assert_eq!(acknowledged.count(), heard.delivered.len(), "{shown}");
        for message in &heard.delivered {
            assert!(message.text.len() <= self.site.max_message_size());
            let lines = message.text.split(|&byte| byte == b'\n');
            let mut lines: Vec<_> = lines.collect();
            let last = lines.pop().expect("a line");
            assert!(!last.contains(&b'\r'), "a bare CR: {shown}");
            for line in lines {
                let bare = line.iter().position(|&byte| byte == b'\r');
                assert_eq!(bare.map(|at| at + 1), Some(line.len()), "{shown}");
            }
            for recipient in &message.envelope.recipients {
                let (local_part, domain) = recipient.address.rsplit_once('@').expect("a domain");
                let Resolution::Found(found) = self.site.resolve(local_part, Some(domain)) else {
                    panic!("taken for {}: {shown}", recipient.address);
                };
                let account = Recipient {
                    id: message.envelope.account,
                    state: AccountState::Active,
                };
                assert_eq!(found.accounts, [account], "{shown}");
            }
        }
        heard
    }
}

/// A peer that sends what it was told to, whatever it is answered.
pub struct Script {
    reads: VecDeque<Vec<u8>>,
    stays: bool,
    /// What each write of the server held.
    pub writes: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Script {
    pub fn new(reads: &[&[u8]], stays: bool) -> Self {
        Self {
            reads: reads.iter().map(|read| read.to_vec()).collect(),
            stays,
            writes: Arc::default(),
        }
    }
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(mut read) = self.reads.pop_front() else {
            // Nothing wakes the session but its own timers.
            return if self.stays {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            };
        };
        let rest = read.split_off(read.len().min(buffer.remaining()));
        buffer.put_slice(&read);
        if !rest.is_empty() {
            self.reads.push_front(rest);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.lock().unwrap().push(bytes.to_vec());
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
