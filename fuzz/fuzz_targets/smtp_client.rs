//! What a mail server says to the delivery of outbound mail
//! (`tabellarius-smtp`), from its greeting to the end of its connection. The
//! same words are read whole and cut into reads: what was sent and what each
//! recipient got of it is the same. Nobody has the message by word of a server
//! that was not sent the whole of it, and none of it leaves when that is not
//! said. A handshake never ends, whatever follows `STARTTLS`, which a session
//! without TLS never sends.

#![no_main]

use std::collections::VecDeque;
use std::io;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};

use libfuzzer_sys::fuzz_target;
use tabellarius_delivery::OutgoingOrigin;
use tabellarius_fuzz::{StreamInput, master_keys, runtime, scratch_dir};
use tabellarius_identity::DkimKeys;
use tabellarius_queue::{Answer, Notify, Protection, Reply};
use tabellarius_smtp::outbound::{
    ClientSession, Deadline, Failure, NotOpened, Opening, Outgoing, Receiver, ReturnPath, Signer,
    Transaction, Transport, Unsigned, Verdict,
};
use tabellarius_store::{Registry, Store};
use tabellarius_tls::{CertificateCheck, ClientTls, Groups, PolicyText};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, DeliveryId};
use tabellarius_types::limits::{OUTBOUND_ANSWER_TEXT_MAX_BYTES, OUTBOUND_REMOTE_ID_MAX_BYTES};
use tabellarius_types::text::is_one_line;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Runtime;

const TEXT: &[u8] = b"Subject: hello\r\n\r\n.hello\r\n";
/// The text as it is sent, with its end.
const SENT: &[u8] = b"Subject: hello\r\n\r\n..hello\r\n.\r\n";
const STARTTLS: &[u8] = b"STARTTLS\r\n";
/// The messages one session sends, while it can.
const MESSAGES: usize = 2;

struct Client {
    runtime: Runtime,
    message: Outgoing<'static>,
    tls: ClientTls,
    _store: Arc<Store>,
}

fn client() -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let runtime = runtime();
        let registry = Arc::new(Registry::builder().build().expect("an empty registry"));
        let (store, text) = runtime.block_on(async {
            let store = Store::open(
                scratch_dir("smtp-client"),
                Arc::new(master_keys()),
                registry,
                Arc::new(SystemClock),
            );
            let store = Arc::new(store.await.expect("a store"));
            let mut text = store.outbound_spool().receive();
            text.append(TEXT).await.expect("room");
            let text = text.finish().await.expect("whole");
            (store, text)
        });
        let delivery = DeliveryId::from_allocated(NonZeroU64::MIN);
        let domain = Arc::new(DomainName::parse("example.org").expect("a name"));
        let receiver = |address: &'static str| Receiver {
            address: address.into(),
            return_path: ReturnPath {
                token: BounceToken::signed(1, delivery, |_| [0xa5; BounceToken::MAC_BYTES]),
                domain: Arc::clone(&domain),
            },
            notify: Some(Notify {
                success: false,
                failure: true,
                delay: true,
            }),
        };
        let addresses = [
            "user01@example.net",
            "us\u{e9}r@example.net",
            "user03@example.net",
        ];
        let message = Unsigned {
            recipients: addresses.map(receiver).into(),
            head: Vec::new(),
            text: text.clone(),
            has_eight_bit: false,
            has_utf8_header: false,
            returned: None,
            id: Some("a+b"),
        };
        // Passed on for somebody else, it is not signed.
        let signer = Signer::new(Arc::new(DkimKeys::default()), Arc::new(NoAlerts));
        let message = runtime.block_on(async {
            let origin = OutgoingOrigin::AliasForward;
            let read = signer.read(&store, text, origin).await.expect("lines");
            let finished = signer.finish(&store, message, &read, 0).await;
            finished.expect("no key is asked for").0
        });
        Client {
            runtime,
            message,
            tls: ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock)),
            _store: store,
        }
    })
}

/// A server that says what the input has, and never looks at what it is sent.
struct Scripted {
    reads: VecDeque<Vec<u8>>,
    sent: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Scripted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(mut read) = self.reads.pop_front() {
            let taken = read.len().min(buffer.remaining());
            buffer.put_slice(&read[..taken]);
            if taken < read.len() {
                read.drain(..taken);
                self.reads.push_front(read);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Scripted {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut sent = self.sent.lock().unwrap_or_else(PoisonError::into_inner);
        sent.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What became of a session.
#[derive(Debug, PartialEq)]
struct Heard {
    opened: Result<Protection, Box<NotOpened>>,
    sent: Vec<u8>,
    transactions: Vec<Transaction>,
}

async fn talk(client: &Client, groups: Option<Groups>, reads: &[&[u8]]) -> Heard {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let stream = Scripted {
        // An empty read is the end of the connection.
        reads: reads
            .iter()
            .filter(|read| !read.is_empty())
            .map(|read| read.to_vec())
            .collect(),
        sent: Arc::clone(&sent),
    };
    let name = |text| DomainName::parse(text).expect("a name");
    let transport = Transport {
        allows_plaintext: true,
        certificate: CertificateCheck::Nothing,
    };
    let opening = Opening {
        mail_host: &name("mail.example.org"),
        server: &name("mx.example.net"),
        transport: &transport,
        groups,
        tls: &client.tls,
        may_be_ourselves: false,
    };
    let mut deadline = Deadline::start();
    let taken = || std::mem::take(&mut *sent.lock().unwrap_or_else(PoisonError::into_inner));
    let mut transactions = Vec::new();
    let mut session = match ClientSession::open(stream, opening, &mut deadline).await {
        Ok(session) => session,
        Err(failed) => {
            // What follows is the handshake, with random numbers.
            let mut sent = taken();
            if let Some(at) = sent
                .windows(STARTTLS.len())
                .position(|line| line == STARTTLS)
            {
                sent.truncate(at + STARTTLS.len());
            }
            return Heard {
                opened: Err(failed),
                sent,
                transactions,
            };
        }
    };
    let mut all = taken();
    for _ in 0..MESSAGES {
        let chosen: Vec<usize> = (0..client.message.recipients.len()).collect();
        let done = session.send(&client.message, &chosen, &mut deadline).await;
        let sent = taken();
        assert_sound(&done, &sent, chosen.len());
        all.extend(sent);
        let is_over = done.broken.is_some();
        transactions.push(done);
        if is_over {
            break;
        }
    }
    Heard {
        opened: Ok(session.protection().clone()),
        sent: all,
        transactions,
    }
}

fn assert_sound(done: &Transaction, sent: &[u8], recipients: usize) {
    assert_eq!(done.verdicts.len(), recipients);
    assert_eq!(done.was_sent, sent.ends_with(SENT));
    for verdict in &done.verdicts {
        match verdict {
            Verdict::Delivered(reply) => {
                assert!(done.was_sent, "nobody was sent the whole");
                assert_eq!(reply.code / 100, 2);
                assert_shown(reply);
            }
            Verdict::Refused(Answer::Reply(reply)) => {
                assert_eq!(reply.code / 100, 5);
                assert_shown(reply);
            }
            Verdict::InAnother(reply) | Verdict::Later(Failure::Refused(reply)) => {
                assert!(reply.code >= 400);
                assert_shown(reply);
            }
            Verdict::Refused(Answer::Own(_)) | Verdict::Lacks(_) | Verdict::Later(_) => {}
        }
    }
}

fn assert_shown(reply: &Reply) {
    assert!(is_one_line(&reply.text));
    assert!(reply.text.capacity() <= OUTBOUND_ANSWER_TEXT_MAX_BYTES);
    let id = reply.remote_id.as_ref().map_or(0, String::capacity);
    assert!(id <= OUTBOUND_REMOTE_ID_MAX_BYTES);
}

fuzz_target!(|input: StreamInput<'_>| {
    for groups in [Some(Groups::AsSet), None] {
        assert_cuts_change_nothing(&input, groups);
    }
});

fn assert_cuts_change_nothing(input: &StreamInput<'_>, groups: Option<Groups>) {
    let client = client();
    let talk = |reads: &[&[u8]]| client.runtime.block_on(talk(client, groups, reads));
    let (whole, cut) = (talk(&[input.stream]), talk(&input.reads()));
    let asks_for_tls = |heard: &Heard| heard.sent.ends_with(STARTTLS);
    if groups.is_none() {
        assert!(!asks_for_tls(&whole), "no TLS is tried");
    }
    if let (Err(_), Err(_)) = (&whole.opened, &cut.opened)
        && asks_for_tls(&whole)
        && asks_for_tls(&cut)
    {
        // What came with the reply to STARTTLS ends the session before the
        // handshake, and what comes after it is the handshake's.
        assert!(whole.transactions.is_empty() && cut.transactions.is_empty());
        return;
    }
    assert_eq!(cut, whole);
}
