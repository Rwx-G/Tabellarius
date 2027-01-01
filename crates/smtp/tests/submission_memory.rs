//! What a session that submits holds in memory at most, against what is
//! reserved for it: alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of submission use the rest")]
mod client;
#[path = "../../types/tests/support/memory.rs"]
mod memory;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of submission use the rest")]
mod submitting;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;
mod unread;

use std::sync::atomic::Ordering;

use memory::private_memory;
use scratch::Scratch;
use submitting::{Desk, SENDER, sign_in};
use tabellarius_crypto::CHUNK_LEN;
use tabellarius_smtp::SubmissionStart;
use tabellarius_tls::verifier::connect_to_go_on_with_handshakes;
use tabellarius_types::limits::{
    SENDING_RECIPIENTS_PER_MESSAGE_MAX, SESSION_READ_BUFFER_BYTES, SPOOL_MEMORY_PER_MESSAGE_BYTES,
    SUBMISSION_SESSION_BYTES, SUBMISSION_SESSIONS_PER_IDENTITY_MAX,
    SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX,
};
use tokio::task::JoinSet;
use unread::{End, TLS_RECORD_BYTES, Unread, leave_unread};

/// Everything a client can have a session hold: the longest envelope, and a
/// message that just went to its file but for its last chunk.
fn longest_session() -> Vec<u8> {
    let domain = format!("{}.example.net", ["d"; 85].join("."));
    let mut sent = sign_in() + &format!("EHLO {}\r\nMAIL FROM:<{SENDER}>\r\n", "h".repeat(255));
    for number in 0..SENDING_RECIPIENTS_PER_MESSAGE_MAX {
        sent += &format!("RCPT TO:<{number:0>64}@{domain}>\r\n");
    }
    for number in 0..SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX {
        sent += &format!("RCPT TO:<gone{number:0>60}@{domain}>\r\n");
    }
    sent += "DATA\r\n";
    let line = "0123456789abcdef0123456789abcd\r\n";
    let size = SPOOL_MEMORY_PER_MESSAGE_BYTES + CHUNK_LEN - SESSION_READ_BUFFER_BYTES as usize;
    sent += &line.repeat(size / line.len());
    sent.into_bytes()
}

/// Has a session in which everything of `sent` is read, and `unread` is not.
async fn fill(sessions: &mut JoinSet<()>, desk: &Desk, sent: &[u8], unread: Unread) -> End {
    // Small, since what it holds counts too.
    let (peer, stream) = tokio::io::duplex(1 << 10);
    let stream = End::new(stream);
    let had_at_rest = stream.had_at_rest.clone();
    sessions.spawn(desk.serve(stream, SubmissionStart::Tls));
    let peer = End::new(peer);
    let connected = connect_to_go_on_with_handshakes(support::MAIL_HOST, peer).await;
    let peer = connected.expect("the handshake is made");
    leave_unread(peer, sent, "354 ", unread, &had_at_rest, sessions).await
}

#[tokio::test]
async fn a_session_that_submits_holds_no_more_than_what_is_reserved() {
    const WARM_UP: usize = 10;
    const SESSIONS: usize = 100;
    let scratch = Scratch::open("submission-memory").await;
    // An identity has so many sessions, all of them on one server.
    let desks: Vec<Desk> = (0..(2 * (WARM_UP + SESSIONS))
        .div_ceil(SUBMISSION_SESSIONS_PER_IDENTITY_MAX))
        .map(|_| {
            let desk = Desk::new(scratch.store.spool().clone());
            desk.site.attributes.lock().unwrap().limits.per_message =
                SENDING_RECIPIENTS_PER_MESSAGE_MAX;
            desk.site.max_message_size.store(1 << 30, Ordering::Relaxed);
            desk
        })
        .collect();
    let mut places = desks
        .iter()
        .flat_map(|desk| [desk; SUBMISSION_SESSIONS_PER_IDENTITY_MAX]);
    let sent = longest_session();
    let mut sessions = JoinSet::new();
    let mut peers = Vec::with_capacity(2 * (WARM_UP + SESSIONS));
    let mut measured = Vec::new();
    for unread in [Unread::Record, Unread::HandshakeMessage] {
        // What the first ones take once and for all is not theirs.
        for _ in 0..WARM_UP {
            let desk = places.next().expect("a place");
            peers.push(fill(&mut sessions, desk, &sent, unread).await);
        }
        let before = private_memory();
        for _ in 0..SESSIONS {
            let desk = places.next().expect("a place");
            peers.push(fill(&mut sessions, desk, &sent, unread).await);
        }
        // They are all open still, so none has the memory of another one.
        assert_eq!(scratch.spool_files().len(), peers.len());
        assert_eq!(sessions.len(), peers.len());
        let held = private_memory().saturating_sub(before) / SESSIONS as u64;
        println!("{unread:?}: {held} bytes for each session, {SUBMISSION_SESSION_BYTES} reserved");
        measured.push(held);
    }
    let [with_record, with_message] = measured[..] else {
        panic!("{measured:?}");
    };
    // The recipients, taken or refused, and the cut record.
    let recipients =
        SENDING_RECIPIENTS_PER_MESSAGE_MAX as usize + SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX;
    let recipients = recipients * 240;
    assert!(
        with_record > (recipients + TLS_RECORD_BYTES) as u64,
        "nothing was measured"
    );
    assert!(with_message > with_record, "the fullest is another one");
    assert!(with_message <= SUBMISSION_SESSION_BYTES, "{with_message}");
    sessions.shutdown().await;
}
