//! What a session holds in memory at most, against what is reserved for it:
//! alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;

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
use tabellarius_smtp::{Deliver, Event, Message, Outcome, Server, Site, serve};
use tabellarius_types::SystemClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    MESSAGE_SIZE_MAX_DEFAULT_BYTES, SESSION_READ_BUFFER_BYTES, SMTP_RECIPIENTS_MAX,
    SMTP_SESSION_BYTES, SPOOL_MEMORY_PER_MESSAGE_BYTES, TLS_SESSION_BYTES,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Takes every address, the tag of which is all of its local part.
struct Anybody;

impl Site for Anybody {
    fn mail_host(&self) -> DomainName {
        DomainName::parse("mail.example.org").expect("a domain name")
    }

    fn resolve(&self, local_part: &str, _: Option<&str>) -> Resolution {
        Resolution::Found(Recipients {
            step: Step::Account,
            tag: Some(local_part.to_owned()),
            accounts: vec![Recipient {
                id: AccountId::from_allocated(NonZeroU64::MIN),
                state: AccountState::Active,
            }],
        })
    }

    fn max_message_size(&self) -> usize {
        MESSAGE_SIZE_MAX_DEFAULT_BYTES
    }

    fn peer_pseudonym(&self, _: IpAddr) -> String {
        String::new()
    }

    fn account_pseudonym(&self, _: AccountId) -> String {
        String::new()
    }

    fn count(&self, event: Event) {
        assert_ne!(event, Event::SessionClosed);
    }
}

struct Nowhere;

impl Deliver for Nowhere {
    fn deliver(&self, _: Message) -> Pin<Box<dyn Future<Output = Outcome> + Send + '_>> {
        Box::pin(async { panic!("no message ends") })
    }
}

/// A peer that sends the bytes of all, then says nothing more. It holds
/// nothing itself.
struct Peer {
    sent: Arc<[u8]>,
    at: usize,
    are_done: Arc<AtomicUsize>,
}

impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let rest = &self.sent[self.at..];
        if rest.is_empty() {
            self.are_done.fetch_add(1, Ordering::Relaxed);
            return Poll::Pending;
        }
        let read = rest.len().min(buffer.remaining());
        buffer.put_slice(&rest[..read]);
        self.at += read;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Peer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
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

#[tokio::test]
async fn a_session_holds_no_more_than_what_is_reserved() {
    const SESSIONS: usize = 100;
    let scratch = Scratch::open("memory").await;
    let server = Arc::new(Server {
        site: Arc::new(Anybody),
        delivery: Arc::new(Nowhere),
        spool: scratch.store.spool().clone(),
        clock: Arc::new(SystemClock),
    });
    let sent: Arc<[u8]> = longest_session().into();
    let are_done = Arc::new(AtomicUsize::new(0));
    let mut sessions = tokio::task::JoinSet::new();
    let mut start = async |number: usize| {
        let peer = Peer {
            sent: sent.clone(),
            at: 0,
            are_done: are_done.clone(),
        };
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        sessions.spawn(serve(
            peer,
            address,
            server.clone(),
            CancellationToken::new(),
        ));
        while are_done.load(Ordering::Relaxed) < number {
            tokio::task::yield_now().await;
        }
    };
    // What the first ones take once and for all is not theirs.
    const WARM_UP: usize = 10;
    for number in 1..=WARM_UP {
        start(number).await;
    }
    let before = private_memory();
    for number in WARM_UP + 1..=WARM_UP + SESSIONS {
        start(number).await;
    }
    let held = private_memory().saturating_sub(before) / SESSIONS as u64;
    assert_eq!(scratch.spool_files().len(), WARM_UP + SESSIONS);
    assert_eq!(scratch.store.spool().memory_in_use(), 0);
    println!("{held} bytes for each session, {SMTP_SESSION_BYTES} reserved");
    // The envelope alone.
    assert!(held > 60_000, "nothing was measured");
    assert!(held + TLS_SESSION_BYTES <= SMTP_SESSION_BYTES, "{held}");
    sessions.shutdown().await;
}
