//! What a session of IMAP holds in memory at most, over TLS, against what is
//! reserved for it: alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

#[path = "../../smtp/tests/support/certificate.rs"]
mod certificate;
#[path = "../../imap/tests/mail_store/mod.rs"]
mod mail_store;

use std::future::{pending, ready};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use mail_store::{MailStore, account};
use tabellarius_delivery::Delivery;
use tabellarius_imap::{
    Credential, Event, Server, SignIn, SignInFailure, SignedIn, SigningIn, Site, Visit, serve,
};
use tabellarius_store::{Asked, MailboxKey, MailboxName, Selecting, StatusItem, Store};
use tabellarius_tls::verifier::{KEY_UPDATE, connect_to_go_on_with_handshakes};
use tabellarius_tls::{Accepted, Certificates, PolicyText, ServerTls, Serves};
use tabellarius_types::SystemClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    IMAP_COMMAND_MAX_BYTES, IMAP_LONG_COMMANDS_MAX, IMAP_SESSION_BYTES,
    IMAP_SESSIONS_PER_ACCOUNT_MAX, IMAP_STRANGER_COMMAND_MAX_BYTES, MESSAGE_SIZE_MAX_DEFAULT_BYTES,
    REFERENCE_LARGEST_MAILBOX_MESSAGES, SELECTED_MAILBOX_BYTES_PER_MESSAGE,
};
use tabellarius_types::peer::Peer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const MAIL_HOST: &str = "mail.example.org";
/// The longest plaintext of a TLS record (RFC 8446, section 5.1).
const TLS_RECORD_BYTES: usize = 1 << 14;
/// Its type, its version and its length.
const TLS_RECORD_HEADER_BYTES: usize = 5;
/// The bytes `rustls` holds at most for a handshake message whose end did not
/// come (its `DeframerVecBuffer`), headers of records included. With so many
/// it refuses to read on.
const RUSTLS_HANDSHAKE_BYTES: usize = 0xffff;

/// Signs everybody in, each to an account of its own but for [`READER`].
#[derive(Default)]
struct Anybody {
    others: AtomicU64,
    readers: AtomicU64,
}

/// The user whose sessions are of the accounts that have mail, as many of each
/// as it may have.
const READER: &str = "reader";
/// The numbers of those accounts, which no other session gets.
const READERS_ACCOUNTS: [u64; 5] = [1 << 32, 2 << 32, 3 << 32, 4 << 32, 5 << 32];

impl SignIn for Anybody {
    fn sign_in(&self, credential: Credential, _: Peer) -> SigningIn<'_> {
        if *credential.username == READER {
            let number = self.readers.fetch_add(1, Ordering::Relaxed);
            let of_account = number as usize / IMAP_SESSIONS_PER_ACCOUNT_MAX;
            return Box::pin(ready(Ok(SignedIn {
                account: account(READERS_ACCOUNTS[of_account]),
                until: Box::pin(pending()),
            })));
        }
        let number = 1 + self.others.fetch_add(1, Ordering::Relaxed);
        let account = NonZeroU64::new(number).map(AccountId::from_allocated);
        let signed_in = account.map(|account| SignedIn {
            account,
            until: Box::pin(pending()),
        });
        Box::pin(ready(signed_in.ok_or(SignInFailure::Refused)))
    }
}

struct Uncounted;

impl Site for Uncounted {
    fn account_pseudonym(&self, _: AccountId) -> String {
        String::new()
    }

    fn quota_bytes(&self, _: AccountId) -> Option<u64> {
        None
    }

    fn max_message_size(&self) -> usize {
        MESSAGE_SIZE_MAX_DEFAULT_BYTES
    }

    fn count(&self, event: Event) {
        panic!("{event:?}");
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

/// What the TLS session holds that is not read yet.
#[derive(Clone, Copy, Debug)]
enum Unread {
    /// The longest record, cut before its end.
    Record,
    /// A handshake message in several records, as long as `rustls` takes one
    /// after the handshake, cut before its end.
    HandshakeMessage,
}

/// What a session of the test has done and holds.
#[derive(Clone, Copy, Debug)]
struct Fill {
    /// The commands it starts with, the sign-in among them.
    first: &'static str,
    /// The bytes of the command that has begun.
    length: usize,
    unread: Unread,
}

/// What the sessions of the test share.
struct Stage {
    server: Arc<Server>,
    accounts: Arc<Anybody>,
    tls: Arc<ServerTls>,
    sessions: JoinSet<()>,
}

impl Stage {
    /// Has a session over TLS in which a sign-in, many commands at once and
    /// the start of a command are read, and what `what` has unread is not.
    /// Gives the connection, without what the client of the test held of it.
    async fn fill(&mut self, what: &Fill) -> End {
        let Fill {
            first,
            length,
            unread,
        } = *what;
        // Small, since what it holds counts too.
        let (peer, stream) = tokio::io::duplex(1 << 10);
        let stream = End::new(stream);
        let had_at_rest = stream.had_at_rest.clone();
        let (server, tls) = (self.server.clone(), self.tls.clone());
        let accounts = self.accounts.clone();
        self.sessions.spawn(async move {
            let address = Peer::direct(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
            let (goodbye, cut) = (CancellationToken::new(), CancellationToken::new());
            let visit = Visit::new(address, (), goodbye, cut);
            let mail_host = DomainName::parse(MAIL_HOST).expect("a domain name");
            let mail_host = &mail_host;
            let accepted = tls.accept(stream, Serves::Imap { mail_host }).await;
            let Ok(Accepted::Stream(stream)) = accepted else {
                panic!("no handshake");
            };
            serve(stream, visit, &server, &*accounts).await;
        });

        let connected = connect_to_go_on_with_handshakes(MAIL_HOST, End::new(peer)).await;
        let (mut heard, mut said) = tokio::io::split(connected.expect("the handshake is made"));
        let command = format!("c ID ({{{length}+}}\r\n{}", "x".repeat(length));
        let sent = first.to_owned() + &"b NOOP\r\n".repeat(2_000) + "l NOOP\r\n";
        let talk = async {
            said.write_all(sent.as_bytes()).await.expect("sent");
            said.write_all(&command.as_bytes()[..length])
                .await
                .expect("sent");
            said.flush().await.expect("sent");
        };
        tokio::join!(talk, read_until(&mut heard, "l OK "));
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
            assert!(self.sessions.try_join_next().is_none(), "a session ended");
            tokio::task::yield_now().await;
        }
        peer
    }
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

/// Has every connection to the database of `account` read what the sessions
/// do: what it keeps of that is of the store, and has a line of its own in the
/// budget.
async fn warm_up(store: &Store, account: AccountId) {
    let inbox = || MailboxName::parse("INBOX").expect("a name");
    let mut asked = Asked::default();
    StatusItem::ALL.iter().for_each(|item| asked.add(*item));
    let read = async || {
        let opened = store.open_mailbox(account, inbox(), |_| Some(()));
        assert!(matches!(opened.await, Ok(Selecting::Opened(_))));
        let key = MailboxKey::Name(inbox());
        store
            .mailbox_status(account, key, asked)
            .await
            .expect("read");
    };
    for _ in 0..3 {
        tokio::join!(read(), read(), read(), read());
    }
}

/// The long commands are few, and counted apart.
#[tokio::test]
async fn a_session_holds_no_more_than_what_is_reserved() {
    let certificates = Arc::new(Certificates::default());
    let mail_host = DomainName::parse(MAIL_HOST).expect("a domain name");
    let (issued, _) = certificate::issue(&mail_host);
    certificates.replace([(mail_host, issued)]);
    let mail = MailStore::open(&READERS_ACCOUNTS).await;
    let mut stage = Stage {
        server: Arc::new(Server::new(
            Arc::new(Uncounted),
            Arc::clone(&mail.store),
            Arc::clone(&mail.directory),
            Arc::new(Delivery::new(Arc::new(SystemClock))),
        )),
        accounts: Arc::default(),
        tls: Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            Arc::new(SystemClock),
            certificates,
        )),
        sessions: JoinSet::new(),
    };
    // What the first ones take once and for all is not theirs.
    const WARM_UP: usize = 6;
    let mut peers = Vec::with_capacity(512);
    let mut measure = async |sessions: usize, what: Fill| {
        for _ in 0..WARM_UP {
            peers.push(stage.fill(&what).await);
        }
        let before = private_memory();
        for _ in 0..sessions {
            peers.push(stage.fill(&what).await);
        }
        // They are all open still, so none has the memory of another one.
        assert_eq!(stage.sessions.len(), peers.len());
        let held = private_memory().saturating_sub(before) / sessions as u64;
        println!("{what:?}: {held} for each session");
        held
    };
    let short = IMAP_STRANGER_COMMAND_MAX_BYTES - 100;
    let signed_in = |length, unread| Fill {
        first: "a LOGIN x y\r\n",
        length,
        unread,
    };
    let with_record = measure(100, signed_in(short, Unread::Record)).await;
    let with_message = measure(100, signed_in(short, Unread::HandshakeMessage)).await;
    assert!(
        with_record > (TLS_RECORD_BYTES + short) as u64,
        "nothing was measured"
    );
    assert!(with_message > with_record, "the fullest is another one");
    assert!(with_message <= IMAP_SESSION_BYTES, "{with_message}");

    // One with the largest Mailbox of the reference load selected, which
    // looked at every message, holds the UIDs beside.
    let messages = REFERENCE_LARGEST_MAILBOX_MESSAGES;
    for reader in READERS_ACCOUNTS {
        mail.fill(account(reader), "INBOX", messages).await;
        warm_up(&mail.store, account(reader)).await;
    }
    let reading = Fill {
        first: "a LOGIN reader y\r\nb LIST \"\" * RETURN (STATUS (MESSAGES UNSEEN SIZE))\r\n\
                c SELECT INBOX\r\n",
        length: short,
        unread: Unread::HandshakeMessage,
    };
    let sessions = READERS_ACCOUNTS.len() * IMAP_SESSIONS_PER_ACCOUNT_MAX - WARM_UP;
    let with_mailbox = measure(sessions, reading).await;
    // Apart from the rest, which was judged above. The allocator gives whole
    // pages, and what the store freed may come back or not.
    let of_messages = messages * SELECTED_MAILBOX_BYTES_PER_MESSAGE;
    let of_mailbox = with_mailbox.saturating_sub(with_message);
    assert!(of_mailbox > of_messages / 2, "{of_mailbox}");
    assert!(of_mailbox <= of_messages + of_messages / 10, "{of_mailbox}");

    let long = IMAP_COMMAND_MAX_BYTES - 100;
    let with_long = measure(
        IMAP_LONG_COMMANDS_MAX - WARM_UP,
        signed_in(long, Unread::HandshakeMessage),
    );
    let with_long = with_long.await;
    assert!(with_long > with_message + (long / 2) as u64, "{with_long}");
    let reserved = IMAP_SESSION_BYTES + IMAP_COMMAND_MAX_BYTES as u64;
    assert!(with_long <= reserved, "{with_long}");
}
