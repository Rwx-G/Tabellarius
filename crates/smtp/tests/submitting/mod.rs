//! A client that submits what it is told to, and a server with one Sending
//! identity. Shared by the tests of `crates/smtp` and by a fuzz target of
//! `fuzz/`.

use std::collections::BTreeSet;
use std::future::Future;
use std::io::Read;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_directory::{AccountState, Resolution};
use tabellarius_identity::{Attributes, SendingIdentity, SuppressionCause};
use tabellarius_queue::{NoPlaces, SuppressedBy, SuppressedRecipient};
use tabellarius_smtp::{
    AccessEnd, Guesses, Submission, SubmissionAccess, SubmissionClient, SubmissionCredential,
    SubmissionEvent, SubmissionRefusal, SubmissionServer, SubmissionSite, SubmissionStart,
    Submitted, SuppressionUnread, serve_submission,
};
use tabellarius_store::Spool;
use tabellarius_tls::{Certificates, ClientStream, PolicyText, ServerTls, TlsProof};
use tabellarius_types::ManualClock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::peer::Peer;
use tabellarius_types::sending::{
    AllowedSender, SendingIdentityName, SendingIdentityType, SendingLimits,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex, split};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::client::connect;
use crate::support::{MAIL_HOST, MAX_SIZE, NOW_UNIX_MS, PEER, certificate, codes, found};

pub const LOGIN: &str = "shop";
pub const SECRET: &str = "correct-horse-battery";
/// An address the identity may send as, by its name.
pub const SENDER: &str = "shop@example.org";
/// The same by a pattern.
pub const SENDER_OF_A_PATTERN: &str = "news-1@example.net";
/// An address on the Suppression list of the identity, as every one that begins
/// so.
pub const GONE: &str = "gone@elsewhere.example";
/// An address on that list because its recipient asked for it.
pub const UNSUBSCRIBED: &str = "unsubscribed@elsewhere.example";
/// The name the host of the client gives itself.
const HELLO: &str = "app.example";
/// What stands for the id of a message.
pub const SOME_ID: &str = "<id>";

/// Sessions over TLS of a client that has signed in, each with what it is
/// about.
pub const SUBMISSIONS: &[(&str, &str)] = &[
    (
        "data",
        "MAIL FROM:<shop@example.org> SIZE=60 BODY=8BITMIME\r\nRCPT TO:<user01@example.org>\r\n\
         RCPT TO:<a@elsewhere.example>\r\nDATA\r\nFrom: Shop <shop@example.org>\r\n\
         Bcc: a@elsewhere.example\r\n\r\n..dot\r\n.\r\nQUIT\r\n",
    ),
    (
        "bdat",
        "MAIL FROM:<shop@example.org>\r\nRCPT TO:<user01@example.org>\r\n\
         BDAT 7\r\nFrom: nBDAT 0\r\nBDAT 21\r\news-1@example.net\r\n\r\nBDAT 1 LAST\r\naNOOP\r\n",
    ),
    (
        "refused-senders",
        "MAIL FROM:<>\r\nMAIL FROM:<other@example.org>\r\nMAIL FROM:<shop@example.org>\r\n\
         RCPT TO:<user01@example.org>\r\nDATA\r\nFrom: other@example.org\r\n\r\n.\r\n\
         MAIL FROM:<shop@example.org> AUTH=<>\r\nRSET\r\n",
    ),
    (
        "refused-recipients",
        "MAIL FROM:<shop@example.org>\r\nRCPT TO:<a@[192.0.2.1]>\r\nRCPT TO:<postmaster>\r\n\
         RCPT TO:<nobody@example.org>\r\nRCPT TO:<closed@example.org>\r\nDATA\r\nNOOP\r\n",
    ),
    (
        "suppressed-recipients",
        "MAIL FROM:<shop@example.org>\r\nRCPT TO:<gone@elsewhere.example>\r\n\
         RCPT TO:<Gone@elsewhere.example>\r\nDATA\r\nRSET\r\nMAIL FROM:<shop@example.org>\r\n\
         RCPT TO:<gone@elsewhere.example>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n\
         From: shop@example.org\r\n\r\n.\r\n",
    ),
    (
        "refused-headers",
        "MAIL FROM:<shop@example.org>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\nno field\r\n\r\n\
         .\r\nMAIL FROM:<shop@example.org>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n\
         From: shop@example.org\r\nFrom: shop@example.org\r\n\r\n.\r\n",
    ),
    (
        "signs-in-again",
        "AUTH LOGIN\r\nEHLO b\r\nSTARTTLS\r\nAUTH PLAIN =\r\nVRFY user01\r\nQUIT\r\n",
    ),
    (
        "smtputf8",
        "MAIL FROM:<shop@example.org> SMTPUTF8\r\nRCPT TO:<caf\u{e9}@caf\u{e9}.example>\r\n\
         DATA\r\nFrom: shop@example.org\r\nSubject: caf\u{e9}\r\n\r\n.\r\n",
    ),
    (
        "malformed-message",
        "MAIL FROM:<shop@example.org>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n\
         From: shop@example.org\r\n\r\na\n.\nNOOP\r\n\r\n.\r\n",
    ),
    (
        "traced",
        "MAIL FROM:<shop@example.org>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n\
         Received: from a ([192.0.2.7])\r\nResent-Bcc: b@example.org\r\n\
         From: shop@example.org\r\n\r\n.\r\n",
    ),
];

pub fn identity() -> SendingIdentityId {
    SendingIdentityId::from_allocated(NonZeroU64::MIN)
}

/// The line that signs in with `login` and `secret` at once.
pub fn plain(login: &str, secret: &str) -> String {
    let credentials = STANDARD.encode(format!("\0{login}\0{secret}"));
    format!("AUTH PLAIN {credentials}\r\n")
}

/// What a client says to sign in, from its first word on.
pub fn sign_in() -> String {
    format!("EHLO {HELLO}\r\n{}", plain(LOGIN, SECRET))
}

fn addresses(recipients: Vec<SuppressedRecipient>) -> Vec<String> {
    recipients
        .into_iter()
        .map(|refused| refused.address)
        .collect()
}

/// A submission as it was to be stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    pub id: String,
    pub identity: SendingIdentityId,
    pub limits: SendingLimits,
    pub hello: String,
    pub sender: String,
    pub smtputf8: bool,
    pub recipients: Vec<String>,
    pub suppressed: Vec<String>,
    pub received: [String; 2],
    pub text: Vec<u8>,
}

struct UntilCancelled(CancellationToken);

impl AccessEnd for UntilCancelled {
    fn is_over(&self) -> bool {
        self.0.is_cancelled()
    }

    fn over(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(self.0.cancelled())
    }
}

/// What the sessions ask, and what they left.
pub struct FakeSubmissionSite {
    pub attributes: Mutex<Attributes>,
    pub max_message_size: AtomicUsize,
    /// Ends every access.
    pub revoked: CancellationToken,
    /// Answers every sign-in, once given.
    pub refusal: Mutex<Option<SubmissionRefusal>>,
    pub is_sending: AtomicBool,
    /// Whether the Suppression list can be read.
    pub is_list_read: AtomicBool,
    /// The refused recipients of each transaction without a message.
    pub noted: Mutex<Vec<Vec<String>>>,
    pub look: Mutex<Result<(), NoPlaces>>,
    /// The recipients it was asked to look for.
    pub looked_for: Mutex<Vec<u32>>,
    pub outcome: Mutex<Submitted>,
    /// Holds each submission back until it is cancelled.
    pub gate: Mutex<Option<CancellationToken>>,
    /// How many submissions came to the gate.
    pub waiting: AtomicUsize,
    /// When each submission that came was to be given up.
    pub given_up_at: Mutex<Vec<Instant>>,
    pub queued: Mutex<Vec<Queued>>,
    pub events: Mutex<Vec<SubmissionEvent>>,
    /// Has the start of a message panic.
    pub is_broken: AtomicBool,
}

impl SubmissionSite for FakeSubmissionSite {
    fn mail_host(&self) -> DomainName {
        DomainName::parse(MAIL_HOST).expect("a domain name")
    }

    fn max_message_size(&self) -> usize {
        self.max_message_size.load(Ordering::Relaxed)
    }

    fn sign_in<'a>(
        &'a self,
        credential: SubmissionCredential,
        peer: &'a Peer,
        _: &'a TlsProof,
    ) -> Pin<Box<dyn Future<Output = Result<SubmissionAccess, SubmissionRefusal>> + Send + 'a>>
    {
        Box::pin(async move {
            assert_eq!(*peer, Peer::direct(PEER));
            if let Some(refusal) = *self.refusal.lock().unwrap() {
                return Err(refusal);
            }
            let is_right = *credential.login == LOGIN && *credential.secret == SECRET;
            let access = SubmissionAccess {
                identity: identity(),
                until: Box::new(UntilCancelled(self.revoked.clone())),
            };
            is_right.then_some(access).ok_or(SubmissionRefusal::Refused)
        })
    }

    fn identity(&self, asked: SendingIdentityId) -> Option<Arc<SendingIdentity>> {
        assert_eq!(asked, identity());
        Some(Arc::new(SendingIdentity {
            name: SendingIdentityName::parse_typed(LOGIN).expect("a name"),
            kind: SendingIdentityType::Transactional,
            is_suspended: false,
            attributes: self.attributes.lock().unwrap().clone(),
            created_at_unix_ms: 0,
        }))
    }

    fn resolve(&self, local_part: &str, domain: &str) -> Resolution {
        match (local_part.to_ascii_lowercase().as_str(), domain) {
            ("user01", "example.org") => found(&[1], AccountState::Active, None),
            ("user02", "example.org") => found(&[2], AccountState::Suspended, None),
            ("closed", "example.org") => found(&[3], AccountState::Closed, None),
            ("abuse", "example.org") => Resolution::NoPostmaster,
            (_, "example.org") => Resolution::Unknown,
            _ => Resolution::NotLocal,
        }
    }

    fn is_sending(&self) -> bool {
        self.is_sending.load(Ordering::Relaxed)
    }

    fn suppression<'a>(
        &'a self,
        asked: SendingIdentityId,
        recipient: &'a AddressKey,
        is_local: bool,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SuppressedBy>, SuppressionUnread>> + Send + 'a>>
    {
        Box::pin(async move {
            assert_eq!(asked, identity());
            if !self.is_list_read.load(Ordering::Relaxed) {
                return Err(SuppressionUnread);
            }
            assert_eq!(is_local, recipient.as_str().ends_with("@example.org"));
            let is_gone = recipient.as_str().starts_with("gone");
            let has_unsubscribed = recipient.as_str() == UNSUBSCRIBED;
            let cause = match has_unsubscribed {
                true => SuppressionCause::Unsubscribed,
                false => SuppressionCause::InvalidAddress,
            };
            Ok((is_gone || has_unsubscribed).then_some(SuppressedBy {
                cause,
                failure: DeliveryId::from_allocated(NonZeroU64::MIN),
                expires_at_unix_ms: cause.expires().then_some(0),
            }))
        })
    }

    fn note_suppressed(
        &self,
        asked: SendingIdentityId,
        at_unix_ms: i64,
        recipients: Vec<SuppressedRecipient>,
    ) {
        assert_eq!((asked, at_unix_ms), (identity(), NOW_UNIX_MS));
        self.noted.lock().unwrap().push(addresses(recipients));
    }

    fn look(
        &self,
        asked: SendingIdentityId,
        limits: &SendingLimits,
        recipients: u32,
    ) -> Result<(), NoPlaces> {
        assert!(!self.is_broken.load(Ordering::Relaxed), "a broken site");
        assert_eq!(asked, identity());
        assert_eq!(*limits, self.attributes.lock().unwrap().limits);
        self.looked_for.lock().unwrap().push(recipients);
        *self.look.lock().unwrap()
    }

    fn submit(
        &self,
        submission: Submission,
    ) -> Pin<Box<dyn Future<Output = Submitted> + Send + '_>> {
        Box::pin(async move {
            let given_up_at = submission.given_up_at;
            self.given_up_at.lock().unwrap().push(given_up_at);
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                self.waiting.fetch_add(1, Ordering::Relaxed);
                gate.cancelled().await;
            }
            let outcome = *self.outcome.lock().unwrap();
            if outcome != Submitted::Stored {
                return outcome;
            }
            assert_eq!(submission.peer, Peer::direct(PEER));
            assert_eq!(submission.submitted_at_unix_ms, NOW_UNIX_MS);
            let mut text = Vec::new();
            let read = submission.text.reader().read_to_end(&mut text);
            read.expect("the message is there");
            assert_eq!(text.len(), submission.text.size());
            self.queued.lock().unwrap().push(Queued {
                id: submission.id,
                identity: submission.identity,
                limits: submission.limits,
                hello: submission.hello,
                sender: submission.sender,
                smtputf8: submission.smtputf8,
                recipients: submission.recipients,
                suppressed: addresses(submission.suppressed),
                received: submission.received,
                text,
            });
            Submitted::Stored
        })
    }

    fn count(&self, event: SubmissionEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// What a client heard, and what its session left.
#[derive(Debug, PartialEq, Eq)]
pub struct Heard {
    /// The lines of the replies, without their CRLF, and with ids masked.
    pub lines: Vec<String>,
    /// The messages stored, with ids masked.
    pub queued: Vec<Queued>,
    pub events: Vec<SubmissionEvent>,
}

impl Heard {
    pub fn codes(&self) -> Vec<String> {
        codes(&self.lines)
    }
}

/// A server and what is around it.
pub struct Desk {
    pub site: Arc<FakeSubmissionSite>,
    pub certificates: Arc<Certificates>,
    /// That of the server, in PEM.
    pub certificate: String,
    pub clock: Arc<ManualClock>,
    pub server: Arc<SubmissionServer>,
    spool: Spool,
    tls: Arc<ServerTls>,
    pub goodbye: CancellationToken,
    pub cut: CancellationToken,
    /// Held once more by each session whose client has not signed in.
    strangers: Arc<()>,
}

impl Desk {
    pub fn new(spool: Spool) -> Self {
        let senders = [SENDER, "news-*@example.net"].map(AllowedSender::parse_typed);
        let site = Arc::new(FakeSubmissionSite {
            attributes: Mutex::new(Attributes {
                senders: senders
                    .into_iter()
                    .collect::<Result<_, _>>()
                    .expect("senders"),
                sources: BTreeSet::new(),
                limits: SendingLimits::default(),
            }),
            max_message_size: AtomicUsize::new(MAX_SIZE),
            revoked: CancellationToken::new(),
            refusal: Mutex::new(None),
            is_sending: AtomicBool::new(true),
            is_list_read: AtomicBool::new(true),
            noted: Mutex::default(),
            look: Mutex::new(Ok(())),
            looked_for: Mutex::default(),
            outcome: Mutex::new(Submitted::Stored),
            gate: Mutex::new(None),
            waiting: AtomicUsize::new(0),
            given_up_at: Mutex::default(),
            queued: Mutex::default(),
            events: Mutex::default(),
            is_broken: AtomicBool::new(false),
        });
        let clock = Arc::new(ManualClock::new(NOW_UNIX_MS));
        let certificates = Arc::new(Certificates::default());
        let mail_host = site.mail_host();
        let (issued, certificate) = certificate::issue(&mail_host);
        certificates.replace([(mail_host, issued)]);
        let tls = ServerTls::new(
            Arc::new(PolicyText::default),
            clock.clone(),
            certificates.clone(),
        );
        let tls = Arc::new(tls);
        let server = SubmissionServer::new(
            site.clone(),
            spool.clone(),
            clock.clone(),
            tls.clone(),
            Arc::new(Guesses::new(clock.clone())),
        );
        Self {
            site,
            certificates,
            certificate,
            clock,
            server: Arc::new(server),
            spool,
            tls,
            goodbye: CancellationToken::new(),
            cut: CancellationToken::new(),
            strangers: Arc::default(),
        }
    }

    /// The sessions whose client has not signed in.
    pub fn strangers(&self) -> usize {
        Arc::strong_count(&self.strangers) - 1
    }

    /// The session over `stream`.
    pub fn serve<S>(&self, stream: S, start: SubmissionStart) -> impl Future<Output = ()> + use<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.serve_by(self.server.clone(), stream, start)
    }

    fn serve_by<S>(
        &self,
        server: Arc<SubmissionServer>,
        stream: S,
        start: SubmissionStart,
    ) -> impl Future<Output = ()> + use<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let client = SubmissionClient {
            peer: Peer::direct(PEER),
            start,
            stranger: Box::new(Arc::clone(&self.strangers)),
        };
        let (goodbye, cut) = (self.goodbye.clone(), self.cut.clone());
        serve_submission(stream, client, server, goodbye, cut)
    }

    /// Has a session on port 465 with a client that says each of `records`,
    /// then leaves, or stays without a word if `stays`.
    pub async fn hear(&self, records: &[&[u8]], stays: bool) -> Heard {
        self.hear_by(self.server.clone(), records, stays).await
    }

    /// The same with a client that leaves, on a server that counted nobody's
    /// guesses yet.
    async fn hear_anew(&self, records: &[&[u8]]) -> Heard {
        let server = SubmissionServer::new(
            self.site.clone(),
            self.spool.clone(),
            self.clock.clone(),
            self.tls.clone(),
            Arc::new(Guesses::new(self.clock.clone())),
        );
        self.hear_by(Arc::new(server), records, false).await
    }

    async fn hear_by(
        &self,
        server: Arc<SubmissionServer>,
        records: &[&[u8]],
        stays: bool,
    ) -> Heard {
        let (peer, stream) = duplex(1 << 20);
        let talk = async {
            let connected = connect(&self.certificate, peer).await;
            let (mut from, mut to) = split(connected.expect("the handshake is made"));
            let say = async {
                for record in records {
                    // The server may have closed.
                    if to.write_all(record).await.is_err() || to.flush().await.is_err() {
                        break;
                    }
                }
                if !stays {
                    let _ = to.shutdown().await;
                }
            };
            let mut heard = Vec::new();
            let (_, ()) = tokio::join!(from.read_to_end(&mut heard), say);
            heard
        };
        let ((), heard) = tokio::join!(self.serve_by(server, stream, SubmissionStart::Tls), talk);
        self.gather(heard)
    }

    /// The same for a client that says `stream` at once and leaves.
    pub async fn say(&self, stream: &str) -> Heard {
        self.hear(&[stream.as_bytes()], false).await
    }

    /// The same for one that signs in first. What it heard of that is left out.
    pub async fn submit(&self, stream: &str) -> Heard {
        let mut heard = self.say(&format!("{}{stream}", sign_in())).await;
        let signed_in = heard.lines.iter().position(|line| line.starts_with("235 "));
        heard.lines.drain(..=signed_in.expect("signed in"));
        assert_eq!(heard.events.remove(0), SubmissionEvent::SignedIn);
        heard
    }

    /// What a client read of the server, and what its session left.
    pub fn gather(&self, heard: Vec<u8>) -> Heard {
        let heard = String::from_utf8(heard).expect("replies are text");
        let mut lines: Vec<_> = heard.split("\r\n").map(str::to_owned).collect();
        assert_eq!(lines.pop().as_deref(), Some(""), "a reply is cut");
        let mut queued = std::mem::take(&mut *self.site.queued.lock().unwrap());
        for message in &mut queued {
            for line in lines.iter_mut().chain(&mut message.received) {
                *line = line.replace(&message.id, SOME_ID);
            }
            message.text = masked(&message.text, message.id.as_bytes());
            message.id = SOME_ID.to_owned();
        }
        let events = std::mem::take(&mut *self.site.events.lock().unwrap());
        Heard {
            lines,
            queued,
            events,
        }
    }

    /// A client whose session goes on beside the test, on port 465.
    pub async fn open(&self) -> Talk {
        let (peer, stream) = duplex(1 << 20);
        let session = tokio::spawn(self.serve(stream, SubmissionStart::Tls));
        let connected = connect(&self.certificate, peer).await;
        let mut talk = Talk {
            stream: connected.expect("the handshake is made"),
            session,
        };
        talk.hear("220 ").await;
        talk
    }

    /// The same, signed in.
    pub async fn open_signed_in(&self) -> Talk {
        let mut talk = self.open().await;
        let answer = talk.say(&sign_in(), "235 ").await;
        assert!(answer.contains("235 2.7.0 "), "{answer}");
        talk
    }

    /// Fails unless the session `said` after the client signed in is the same
    /// whole and as `records`, and one no client can take advantage of, and that
    /// the same words have nothing stored of a client that has not signed in.
    pub async fn assert_sound(&self, said: &[u8], records: &[&[u8]]) -> Heard {
        let shown = said.escape_ascii();
        let sign_in = sign_in();
        let whole = self.hear_anew(&[sign_in.as_bytes(), said]).await;
        let mut cut = vec![sign_in.as_bytes()];
        cut.extend_from_slice(records);
        assert_eq!(self.hear_anew(&cut).await, whole, "{shown}");
        assert!(
            !whole.events.contains(&SubmissionEvent::SessionPanicked),
            "{shown}"
        );
        let acknowledged = whole.lines.iter().filter(|line| line.contains(SOME_ID));
        assert_eq!(acknowledged.count(), whole.queued.len(), "{shown}");
        for message in &whole.queued {
            self.assert_may_leave(message, said);
        }
        let hello = format!("EHLO {HELLO}\r\n");
        let stranger = self.hear_anew(&[hello.as_bytes(), said]).await;
        // It may sign in by itself.
        let is_stranger = !stranger.events.contains(&SubmissionEvent::SignedIn);
        assert!(!is_stranger || stranger.queued.is_empty(), "{shown}");
        whole
    }

    fn assert_may_leave(&self, message: &Queued, said: &[u8]) {
        let shown = said.escape_ascii();
        let attributes = self.site.attributes.lock().unwrap();
        let allows = |address: &str| {
            let mut senders = attributes.senders.iter();
            senders.any(|sender| sender.allows(address))
        };
        assert!(allows(&message.sender), "{shown}");
        assert!(!message.recipients.is_empty(), "{shown}");
        let read = tabellarius_mime::OutgoingHeader::read(header_of(&message.text));
        let read = read.unwrap_or_else(|why| panic!("{why}: {shown}"));
        assert!(allows(read.from()), "{shown}");
        let text = &message.text;
        assert!(text.ends_with(b"\r\n"), "{shown}");
        for (at, byte) in text.iter().enumerate() {
            match byte {
                b'\r' => assert_eq!(text.get(at + 1), Some(&b'\n'), "{shown}"),
                b'\n' => assert!(at > 0 && text[at - 1] == b'\r', "{shown}"),
                _ => {}
            }
        }
        let peer = PEER.to_string();
        let header = header_of(text).to_ascii_lowercase();
        for field in header.split(|byte| *byte == b'\n') {
            let is = |name: &[u8]| field.starts_with(name);
            assert!(!is(b"bcc:") && !is(b"resent-bcc:"), "{shown}");
        }
        for (name, value) in tabellarius_mime::fields(&header) {
            if matches!(name, b"received" | b"x-originating-ip") {
                let mut runs = value.split(|byte| !matches!(byte, b'0'..=b'9' | b'.'));
                assert!(runs.all(|run| run != peer.as_bytes()), "{shown}");
            }
        }
        for private in [&*peer, HELLO] {
            let private = private.as_bytes();
            let is_told = holds(text, private);
            assert!(!is_told || may_have_said(said, private), "{shown}");
        }
        for line in &message.received {
            assert!(!line.contains(&peer) && !line.contains(HELLO), "{shown}");
        }
    }
}

/// Whether the message of a client that `said` this may hold `text` because the
/// client wrote it there, in pieces if it sent the message in chunks.
fn may_have_said(said: &[u8], text: &[u8]) -> bool {
    let mut left = said.iter();
    let mut is_there_in_pieces = || text.iter().all(|byte| left.any(|other| other == byte));
    holds(said, text) || holds(&said.to_ascii_lowercase(), b"bdat") && is_there_in_pieces()
}

fn holds(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|window| window == part)
}

/// The header of `text`, with its empty line if it has one.
pub fn header_of(text: &[u8]) -> &[u8] {
    if text.starts_with(b"\r\n") {
        return &text[..2];
    }
    let end = text.windows(4).position(|part| part == b"\r\n\r\n");
    end.map_or(text, |end| &text[..end + 4])
}

fn masked(text: &[u8], id: &[u8]) -> Vec<u8> {
    let mut masked = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.windows(id.len()).position(|part| part == id) {
        masked.extend_from_slice(&rest[..at]);
        masked.extend_from_slice(SOME_ID.as_bytes());
        rest = &rest[at + id.len()..];
    }
    masked.extend_from_slice(rest);
    masked
}

/// A client that says one thing after the other.
pub struct Talk {
    pub stream: ClientStream<DuplexStream>,
    pub session: JoinHandle<()>,
}

impl Talk {
    /// Says `what` and gives what it hears up to a line that starts with
    /// `last`.
    pub async fn say(&mut self, what: &str, last: &str) -> String {
        self.tell(what).await;
        self.hear(last).await
    }

    pub async fn tell(&mut self, what: &str) {
        self.stream.write_all(what.as_bytes()).await.expect("sent");
        self.stream.flush().await.expect("sent");
    }

    pub async fn hear(&mut self, last: &str) -> String {
        let mut heard = String::new();
        let mut part = [0; 1 << 10];
        loop {
            let is_there = heard.lines().any(|line| line.starts_with(last));
            if is_there && heard.ends_with("\r\n") {
                return heard;
            }
            let read = self.stream.read(&mut part).await.expect("read");
            assert!(read > 0, "closed: {heard}");
            heard += std::str::from_utf8(&part[..read]).expect("replies are text");
        }
    }

    /// What it hears until the server closes.
    pub async fn hear_the_end(mut self) -> String {
        let mut heard = Vec::new();
        let _ = self.stream.read_to_end(&mut heard).await;
        drop(self.stream);
        self.session.await.expect("no panic");
        String::from_utf8(heard).expect("replies are text")
    }
}
