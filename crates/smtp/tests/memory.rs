//! What a session holds in memory at most, against what is reserved for it:
//! alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use scratch::Scratch;
use tabellarius_crypto::CHUNK_LEN;
use tabellarius_directory::{AccountState, Recipient, Recipients, Resolution, Step};
use tabellarius_smtp::{Deliver, Event, Guesses, Message, Outcome, Server, Site, serve};
use tabellarius_spam::SenderCheck;
use tabellarius_tls::verifier::{KEY_UPDATE, connect_to_go_on_with_handshakes};
use tabellarius_tls::{Certificates, PolicyText, ServerTls};
use tabellarius_types::SystemClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ALIAS_TARGETS_MAX, MESSAGE_SIZE_MAX_DEFAULT_BYTES, SESSION_READ_BUFFER_BYTES,
    SMTP_RECIPIENTS_MAX, SMTP_SESSION_BYTES, SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tabellarius_types::peer::{OriginalClient, Peer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// The longest plaintext of a TLS record (RFC 8446, section 5.1).
const TLS_RECORD_BYTES: usize = 1 << 14;
/// Its type, its version and its length.
const TLS_RECORD_HEADER_BYTES: usize = 5;
/// The bytes `rustls` holds at most for a handshake message whose end did not
/// come (its `DeframerVecBuffer`), headers of records included. With so many
/// it refuses to read on.
const RUSTLS_HANDSHAKE_BYTES: usize = 0xffff;

/// Takes every address, the tag of which is all of its local part, for as
/// many accounts as an Alias may lead to.
struct Anybody;

impl Site for Anybody {
    fn mail_host(&self) -> DomainName {
        DomainName::parse("mail.example.org").expect("a domain name")
    }

    fn resolve(&self, local_part: &str, _: Option<&str>) -> Resolution {
        Resolution::Found(Recipients {
            step: Step::Account,
            tag: Some(local_part.to_owned()),
            accounts: (1..=ALIAS_TARGETS_MAX as u64)
                .filter_map(NonZeroU64::new)
                .map(|number| Recipient {
                    id: AccountId::from_allocated(number),
                    state: AccountState::Active,
                })
                .collect(),
        })
    }

    fn max_message_size(&self) -> usize {
        MESSAGE_SIZE_MAX_DEFAULT_BYTES
    }

    fn check_sender(
        &self,
        _: &OriginalClient,
        _: Option<&str>,
        _: &DomainName,
    ) -> Option<SenderCheck> {
        None
    }

    fn peer_pseudonym(&self, _: IpAddr) -> String {
        String::new()
    }

    fn account_pseudonym(&self, _: AccountId) -> String {
        String::new()
    }

    fn count(&self, event: Event) {
        assert_ne!(event, Event::TimedOut);
    }
}

struct Nowhere;

impl Deliver for Nowhere {
    fn deliver(&self, _: Message) -> Pin<Box<dyn Future<Output = Outcome> + Send + '_>> {
        Box::pin(async { panic!("no message ends") })
    }
}

/// One end of a connection, which says how many bytes it took and whether it
/// waits for more.
struct End {
    stream: DuplexStream,
    /// The bytes written.
    sent: Arc<AtomicUsize>,
    /// The bytes read when there was nothing more to read last.
    had_at_rest: Arc<AtomicUsize>,
    read: usize,
}

impl End {
    fn new(stream: DuplexStream) -> Self {
        Self {
            stream,
            sent: Arc::default(),
            had_at_rest: Arc::default(),
            read: 0,
        }
    }
}

impl AsyncRead for End {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.stream).poll_read(context, buffer);
        self.read += buffer.filled().len() - before;
        if polled.is_pending() {
            self.had_at_rest.store(self.read, Ordering::Relaxed);
        }
        polled
    }
}

impl AsyncWrite for End {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.stream).poll_write(context, bytes);
        if let Poll::Ready(Ok(written)) = polled {
            self.sent.fetch_add(written, Ordering::Relaxed);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// The private memory of this process, in bytes.
fn private_memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
    1_024
        * kib
            .expect("a size")
            .trim()
            .parse::<u64>()
            .expect("a number")
}

/// Everything a peer can have a session hold: the longest envelope, and a
/// message that just went to its file but for its last chunk.
fn longest_session() -> Vec<u8> {
    let domain = format!("{}.example.org", ["d"; 85].join("."));
    let mut sent = format!(
        "EHLO {}\r\nMAIL FROM:<{}@{domain}> ENVID={}\r\n",
        "h".repeat(255),
        "s".repeat(64),
        "e".repeat(100),
    );
    for _ in 0..SMTP_RECIPIENTS_MAX {
        sent += &format!(
            "RCPT TO:<{}@{domain}> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT=rfc822;{}\r\n",
            "r".repeat(64),
            "o".repeat(490),
        );
    }
    sent += "DATA\r\n";
    let line = "0123456789abcdef0123456789abcd\r\n";
    let size = SPOOL_MEMORY_PER_MESSAGE_BYTES + CHUNK_LEN - SESSION_READ_BUFFER_BYTES as usize;
    sent += &line.repeat(size / line.len());
    sent.into_bytes()
}

/// What the TLS session holds that is not read yet.
#[derive(Clone, Copy, Debug)]
enum Unread {
    /// The longest record, cut before its end.
    Record,
    /// A handshake message in several records, as long as `rustls` takes one
    /// after the handshake, cut before its end.
    HandshakeMessage,
}

/// Has a session over TLS in which everything of `sent` is read, and `unread`
/// is not. Gives the connection, without what the client of the test held of
/// it.
async fn fill(
    sessions: &mut JoinSet<()>,
    server: &Arc<Server>,
    sent: &[u8],
    unread: Unread,
) -> End {
    // Small, since what it holds counts too.
    let (peer, stream) = tokio::io::duplex(1 << 10);
    let stream = End::new(stream);
    let had_at_rest = stream.had_at_rest.clone();
    let peer_address = Peer::direct(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    let (goodbye, cut) = (CancellationToken::new(), CancellationToken::new());
    sessions.spawn(serve(stream, peer_address, server.clone(), goodbye, cut));

    let mut peer = End::new(peer);
    peer.write_all(b"EHLO a\r\nSTARTTLS\r\n")
        .await
        .expect("sent");
    read_until(&mut peer, "220 2.0.0 ").await;
    let connected = connect_to_go_on_with_handshakes(support::MAIL_HOST, peer).await;
    let (mut heard, mut said) = tokio::io::split(connected.expect("the handshake is made"));
    let talk = async {
        said.write_all(sent).await.expect("sent");
        said.flush().await.expect("sent");
    };
    tokio::join!(talk, read_until(&mut heard, "354 "));
    let mut peer = heard.unsplit(said);
    let before = peer.get_ref().0.sent.load(Ordering::Relaxed);
    let most = match unread {
        Unread::Record => TLS_RECORD_HEADER_BYTES + TLS_RECORD_BYTES + 256,
        Unread::HandshakeMessage => {
            // Its type and its length: more than what comes.
            let mut message = vec![KEY_UPDATE, 0, 0xff, 0xff];
            message.resize(3 * TLS_RECORD_BYTES, 0);
            peer.write_all(&message).await.expect("sent");
            peer.flush().await.expect("sent");
            RUSTLS_HANDSHAKE_BYTES
        }
    };
    let (mut peer, _) = peer.into_inner();
    let sent = peer.sent.load(Ordering::Relaxed) - before;
    // The header of a record, of data for all the server knows, and what
    // leaves it one byte short of the end.
    let rest = most - sent - TLS_RECORD_HEADER_BYTES;
    let [high, low] = u16::try_from(rest).expect("a length").to_be_bytes();
    peer.write_all(&[23, 3, 3, high, low]).await.expect("sent");
    peer.write_all(&vec![0; rest - 1]).await.expect("sent");
    while had_at_rest.load(Ordering::Relaxed) < peer.sent.load(Ordering::Relaxed) {
        assert_eq!(sessions.try_join_next().map(|ended| ended.is_ok()), None);
        tokio::task::yield_now().await;
    }
    peer
}

async fn read_until(peer: &mut (impl AsyncRead + Unpin), last: &str) {
    let mut heard = String::new();
    let mut part = [0; 1 << 10];
    while !heard.contains(last) {
        let read = peer.read(&mut part).await.expect("read");
        assert!(read > 0, "closed: {heard}");
        heard += std::str::from_utf8(&part[..read]).expect("replies are text");
    }
}

#[tokio::test]
async fn a_session_holds_no_more_than_what_is_reserved() {
    const SESSIONS: usize = 100;
    let scratch = Scratch::open("memory").await;
    let clock = Arc::new(SystemClock);
    let certificates = Arc::new(Certificates::default());
    let mail_host = Anybody.mail_host();
    let (issued, _) = support::certificate::issue(&mail_host);
    certificates.replace([(mail_host, issued)]);
    let server = Arc::new(Server {
        site: Arc::new(Anybody),
        delivery: Arc::new(Nowhere),
        spool: scratch.store.spool().clone(),
        clock: clock.clone(),
        tls: Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            clock.clone(),
            certificates,
        )),
        guesses: Arc::new(Guesses::new(clock)),
    });
    let sent = longest_session();
    let mut sessions = JoinSet::new();
    let mut peers = Vec::with_capacity(2 * (WARM_UP + SESSIONS));
    // What the first ones take once and for all is not theirs.
    const WARM_UP: usize = 10;
    let mut measured = Vec::new();
    for unread in [Unread::Record, Unread::HandshakeMessage] {
        for _ in 0..WARM_UP {
            peers.push(fill(&mut sessions, &server, &sent, unread).await);
        }
        let before = private_memory();
        for _ in 0..SESSIONS {
            peers.push(fill(&mut sessions, &server, &sent, unread).await);
        }
        // They are all open still, so none has the memory of another one.
        assert_eq!(scratch.spool_files().len(), peers.len());
        assert_eq!(sessions.len(), peers.len());
        assert_eq!(scratch.store.spool().memory_in_use(), 0);
        let held = private_memory().saturating_sub(before) / SESSIONS as u64;
        println!("{unread:?}: {held} bytes for each session, {SMTP_SESSION_BYTES} reserved");
        measured.push(held);
    }
    let [with_record, with_message] = measured[..] else {
        panic!("{measured:?}");
    };
    // The envelope with the accounts, and the cut record.
    let accounts = SMTP_RECIPIENTS_MAX * ALIAS_TARGETS_MAX * size_of::<AccountId>();
    assert!(
        with_record > (60_000 + accounts + TLS_RECORD_BYTES) as u64,
        "nothing was measured"
    );
    assert!(with_message > with_record, "the fullest is another one");
    assert!(with_message <= SMTP_SESSION_BYTES, "{with_message}");
    sessions.shutdown().await;
}
