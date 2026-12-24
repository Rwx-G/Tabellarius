//! A server whose accounts are made up, and peers that say what they were
//! told to. Whoever includes this has a store without an account in
//! `mail_store::empty_store` beside it.

use std::collections::VecDeque;
use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use imap_codec::ResponseCodec;
use imap_codec::decode::Decoder;
use tabellarius_delivery::Delivery;
use tabellarius_imap::{
    Credential, Event, Server, SignIn, SignInFailure, SignedIn, SigningIn, Site, Visit, serve,
    serve_plaintext,
};
use tabellarius_types::SystemClock;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{IMAP_SELECTED_MESSAGES_MAX, MESSAGE_SIZE_MAX_DEFAULT_BYTES};
use tabellarius_types::peer::Peer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use super::mail_store::{Kept, empty_store};

/// The password of every account.
pub const PASSWORD: &str = "correct horse";
/// What is listed once somebody signed in.
pub const SIGNED_IN: &str = "CAPABILITY IMAP4rev1 IMAP4rev2 LITERAL+ ID ENABLE IDLE CONDSTORE \
     QRESYNC NAMESPACE UNSELECT UIDPLUS MOVE CHILDREN \
     LIST-EXTENDED LIST-STATUS SPECIAL-USE STATUS=SIZE ESEARCH SEARCHRES SORT THREAD=REFERENCES \
     BINARY QUOTA \
     QUOTA=RES-STORAGE UTF8=ACCEPT";
/// The user whose sign-in takes [`SLOW_SIGN_IN`].
pub const SLOW: &str = "slow";
pub const SLOW_SIGN_IN: Duration = Duration::from_secs(4);
/// The user whose sign-in never ends.
pub const NEVER: &str = "never";
/// The user whose sign-in panics.
pub const PANICS: &str = "panics";
/// The user nobody can tell anything about for now.
pub const UNKNOWN_FOR_NOW: &str = "unknown-for-now";
/// Who came after too many others, and has to wait.
pub const LIMITED: &str = "limited";
pub const LIMITED_FOR: Duration = Duration::from_millis(41_001);
/// The user whose name in the logs panics, once signed in.
pub const HAS_NO_PSEUDONYM: u64 = 666;

/// The user whose sign-in is taken back before its answer is sent.
pub const TAKEN_BACK: u64 = 667;

/// What the server is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    Plaintext,
    /// What a handshake gave, for all the session knows.
    Tls,
}

/// The accounts are numbers, which are their user names too.
#[derive(Default)]
pub struct Accounts {
    /// The user names and passwords that were asked about.
    pub asked: Mutex<Vec<(String, String)>>,
    /// Those of the sessions opened, in order: each ends once its own is
    /// cancelled.
    pub grants: Mutex<Vec<CancellationToken>>,
}

impl SignIn for Accounts {
    fn sign_in(&self, credential: Credential, peer: Peer) -> SigningIn<'_> {
        assert_eq!(peer, Peer::direct(PEER));
        let username = credential.username.to_string();
        let password = credential.password.to_string();
        let mut asked = self.asked.lock().unwrap();
        asked.push((username.clone(), password.clone()));
        Box::pin(async move {
            let username = match username.as_str() {
                SLOW => {
                    tokio::time::sleep(SLOW_SIGN_IN).await;
                    "7"
                }
                NEVER => pending().await,
                UNKNOWN_FOR_NOW => return Err(SignInFailure::Unavailable),
                LIMITED => return Err(SignInFailure::Limited { wait: LIMITED_FOR }),
                PANICS => panic!("a sign-in that fails on purpose"),
                other => other,
            };
            let account = username.parse().ok().map(AccountId::from_allocated);
            let account = account
                .filter(|_| password == PASSWORD)
                .ok_or(SignInFailure::Refused)?;
            let grant = CancellationToken::new();
            if account.allocated().get() == TAKEN_BACK {
                grant.cancel();
            }
            self.grants.lock().unwrap().push(grant.clone());
            Ok(SignedIn {
                account,
                until: Box::pin(grant.cancelled_owned()),
            })
        })
    }
}

#[derive(Default)]
pub struct Counters {
    pub events: Mutex<Vec<Event>>,
    /// Whether counting panics.
    pub is_broken: AtomicBool,
    /// The bytes every account may take.
    pub quota: Mutex<Option<u64>>,
    /// The largest message, unless it is the default.
    pub largest: Mutex<Option<usize>>,
}

impl Site for Counters {
    fn account_pseudonym(&self, account: AccountId) -> String {
        let unnamed = NonZeroU64::new(HAS_NO_PSEUDONYM).expect("a number");
        assert_ne!(account, AccountId::from_allocated(unnamed));
        "account-pseudonym".to_owned()
    }

    fn quota_bytes(&self, _: AccountId) -> Option<u64> {
        *self.quota.lock().unwrap()
    }

    fn max_message_size(&self) -> usize {
        let largest = *self.largest.lock().unwrap();
        largest.unwrap_or(MESSAGE_SIZE_MAX_DEFAULT_BYTES)
    }

    fn count(&self, event: Event) {
        assert!(!self.is_broken.load(Ordering::Relaxed), "broken on purpose");
        self.events.lock().unwrap().push(event);
    }
}

pub const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

/// What a peer and the server had to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub lines: Vec<String>,
    pub events: Vec<Event>,
    /// The credentials the server looked at.
    pub asked: Vec<(String, String)>,
    /// Whether the stream was given back for a handshake.
    pub is_given_back: bool,
}

pub struct Stage {
    pub accounts: Arc<Accounts>,
    pub site: Arc<Counters>,
    pub server: Arc<Server>,
    #[allow(dead_code, reason = "one of those who include this looks at it")]
    pub delivery: Arc<Delivery>,
    pub goodbye: CancellationToken,
    pub cut: CancellationToken,
}

impl Default for Stage {
    /// One whose accounts have no mail.
    fn default() -> Self {
        Self::over(empty_store())
    }
}

impl Stage {
    /// One whose mail is in the store of `kept`.
    pub fn over(kept: Kept) -> Self {
        Self::with_room(kept, IMAP_SELECTED_MESSAGES_MAX)
    }

    /// The same, with room for so many messages in the selected Mailboxes.
    pub fn with_room((store, directory): Kept, messages: usize) -> Self {
        let accounts = Arc::new(Accounts::default());
        let site = Arc::new(Counters::default());
        let delivery = Arc::new(Delivery::new(Arc::new(SystemClock)));
        let server = Server::new(site.clone(), store, directory, Arc::clone(&delivery));
        Self {
            server: Arc::new(server.selecting_at_most(messages)),
            delivery,
            accounts,
            site,
            goodbye: CancellationToken::new(),
            cut: CancellationToken::new(),
        }
    }
}

impl Stage {
    pub fn visit(&self, stranger: impl Send + 'static) -> Visit {
        let (goodbye, cut) = (self.goodbye.clone(), self.cut.clone());
        Visit::new(Peer::direct(PEER), stranger, goodbye, cut)
    }

    /// Serves `stream` to the end. Says whether it was given back.
    pub async fn serve(&self, over: Over, stream: impl AsyncRead + AsyncWrite + Unpin) -> bool {
        let visit = self.visit(());
        match over {
            Over::Plaintext => serve_plaintext(stream, visit, &self.server).await.is_some(),
            Over::Tls => {
                serve(stream, visit, &self.server, &*self.accounts).await;
                false
            }
        }
    }

    /// Has a session with a peer that sends `reads`, then leaves, or `stays`
    /// silent.
    pub async fn hear(&self, over: Over, reads: &[&[u8]], stays: bool) -> Heard {
        let script = Script::new(reads, stays);
        let writes = script.writes.clone();
        let is_given_back = self.serve(over, script).await;
        let written = writes.lock().unwrap().concat();
        self.gather(&written, is_given_back)
    }

    /// What the peer read of the server, every line of which has to be one a
    /// client can read.
    pub fn gather(&self, written: &[u8], is_given_back: bool) -> Heard {
        Heard {
            lines: lines(written),
            events: std::mem::take(&mut *self.site.events.lock().unwrap()),
            asked: std::mem::take(&mut *self.accounts.asked.lock().unwrap()),
            is_given_back,
        }
    }
}

/// What follows the `ESEARCH` that `written` starts with, or nothing when it
/// starts with something else. The codec knows none (RFC 4731, section 3.1).
pub fn after_esearch(written: &[u8]) -> Option<&[u8]> {
    let told = written.strip_prefix(b"* ESEARCH ")?;
    let end = told.windows(2).position(|pair| pair == b"\r\n");
    let (told, after) = told.split_at(end.expect("an answer is cut"));
    let told = std::str::from_utf8(told).expect("answers are text");
    let mut words = told.split(' ');
    assert_eq!(words.next(), Some("(TAG"), "{told}");
    let tag = words.next().expect("a tag");
    assert!(tag.starts_with('"') && tag.ends_with("\")"), "{told}");
    let mut words = words.peekable();
    words.next_if_eq(&"UID");
    let mut names = vec!["MODSEQ", "ALL", "COUNT", "MAX", "MIN"];
    while let Some(name) = words.next() {
        // Each at most once, in the order they are told in.
        while names.pop().expect("a name of a result") != name {}
        let numbers = words.next().expect("a value").split([',', ':']);
        let numbers: Vec<u64> = numbers
            .map(|text| text.parse().expect("a number"))
            .collect();
        assert!(name == "ALL" || numbers.len() == 1, "{told}");
        assert!(name == "COUNT" || !numbers.contains(&0), "{told}");
        assert!(numbers.is_sorted_by(|one, next| one < next), "{told}");
    }
    Some(&after[2..])
}

/// What comes after the result of a `SORT` or a `THREAD`, when `written` begins
/// with one: the codec reads lists of a few levels only. Its lists have to be
/// those of RFC 5256, section 5: a message, those below it one after the other,
/// then two lists or more, or none.
pub fn after_arrangement(written: &[u8]) -> Option<&[u8]> {
    let end = || written.windows(2).position(|pair| pair == b"\r\n");
    let (is_thread, told) = match written.strip_prefix(b"* SORT") {
        Some(told) => (false, told),
        None => (true, written.strip_prefix(b"* THREAD")?),
    };
    let after = &written[end().expect("an answer is cut") + 2..];
    let told = &told[..told.len() - after.len() - 2];
    let shown = told.escape_ascii();
    // The MODSEQ of a `SORT` that found something (RFC 7162, section 3.1.9).
    let modseq = told.windows(9).position(|part| part == b" (MODSEQ ");
    let told = match modseq.filter(|at| !is_thread && *at > 0) {
        Some(at) => {
            let value = told[at + 9..].strip_suffix(b")").expect("a MODSEQ ends");
            let value = std::str::from_utf8(value).expect("a number");
            assert!(value.parse::<u64>().expect("a number") > 0, "{shown}");
            &told[..at]
        }
        None => told,
    };
    // What each list that is open has: its messages, and its lists.
    let mut open: Vec<(usize, usize)> = Vec::new();
    let mut before = b' ';
    let mut bytes = told.iter().copied().enumerate().peekable();
    if let Some((_, first)) = bytes.next() {
        assert_eq!(first, b' ', "{shown}");
        assert!(told.len() > 1, "{shown}");
    }
    while let Some((at, byte)) = bytes.next() {
        match byte {
            b'1'..=b'9' => {
                assert!(!is_thread || matches!(before, b'(' | b' '), "{shown}");
                while bytes.next_if(|(_, byte)| byte.is_ascii_digit()).is_some() {}
                match open.last_mut() {
                    Some((messages, 0)) => *messages += 1,
                    Some(_) => panic!("a message after a list: {shown}"),
                    None => assert!(!is_thread, "outside of a list: {shown}"),
                }
            }
            b'(' if is_thread => {
                assert!(!before.is_ascii_digit(), "{shown}");
                assert!(at == 1 || before != b' ' || !open.is_empty(), "{shown}");
                if let Some((_, lists)) = open.last_mut() {
                    *lists += 1;
                }
                open.push((0, 0));
            }
            b')' => {
                let (messages, lists) = open.pop().expect("a list is open");
                assert!(before != b' ' && messages + lists > 0, "{shown}");
                assert_ne!(lists, 1, "a list for nothing: {shown}");
            }
            b' ' => assert!(before.is_ascii_digit(), "{shown}"),
            _ => panic!("{shown}"),
        }
        before = byte;
    }
    assert!(
        open.is_empty() && (told.is_empty() || before != b' '),
        "{shown}"
    );
    Some(after)
}

/// The lines of `written`, each a response the codec reads whole.
pub fn lines(written: &[u8]) -> Vec<String> {
    let mut rest = written;
    while !rest.is_empty() {
        if let Some(after) = after_esearch(rest).or_else(|| after_arrangement(rest)) {
            rest = after;
            continue;
        }
        let read = ResponseCodec::new().decode(rest);
        let Ok((after, response)) = read else {
            panic!("no response: {}", rest.escape_ascii());
        };
        let is_preauth = format!("{response:?}").contains("PreAuth");
        assert!(!is_preauth, "{response:?}");
        rest = after;
    }
    let written = std::str::from_utf8(written).expect("answers are text");
    let mut lines: Vec<_> = written.split("\r\n").map(str::to_owned).collect();
    assert_eq!(lines.pop().as_deref(), Some(""), "an answer is cut");
    lines
}

/// Fails unless a new server answers `stream` the same whole and in `reads`.
pub async fn assert_same(over: Over, stream: &[u8], reads: &[&[u8]]) -> Heard {
    let heard = Stage::default().hear(over, &[stream], false).await;
    let cut = Stage::default().hear(over, reads, false).await;
    assert_eq!(cut, heard, "{}", stream.escape_ascii());
    heard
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
            reads: reads
                .iter()
                // One of no byte would be the end.
                .filter(|read| !read.is_empty())
                .map(|read| read.to_vec())
                .collect(),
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
