//! What a peer of port 25 is answered, and what becomes of its messages,
//! without a socket.

#![forbid(unsafe_code)]

mod logs;
mod scratch;
#[expect(dead_code, reason = "the tests of the directory use the rest")]
mod support;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use logs::Lines;
use scratch::Scratch;
use support::{
    DIALOGUES, Heard, MAIL_HOST, MAX_SIZE, NOW_UNIX_MS, PEER, RELAY, Script, Stage, account, found,
    timed,
};
use tabellarius_crypto::{CHUNK_LEN, TAG_LEN};
use tabellarius_directory::{AccountState, Resolution, Step};
use tabellarius_smtp::{
    Envelope, Event, Message, Notify, OriginalRecipient, Outcome, Recipient, Returned,
};
use tabellarius_spam::{DangerousFile, FileClass, RefusalReason, Refusals};
use tabellarius_types::Clock;
use tabellarius_types::limits::{
    DRAIN_LINGER, SESSION_READ_BUFFER_BYTES, SMTP_COMMAND_TIMEOUT, SMTP_DATA_READ_TIMEOUT,
    SMTP_EXCESS_BYTES_MAX, SMTP_GUESS_WAIT, SMTP_GUESSES_MAX, SMTP_GUESSES_PERIOD,
    SMTP_IDLE_COMMANDS_MAX, SMTP_LINGER, SMTP_MESSAGE_SIZE_MAX_BYTES, SMTP_RECEIVED_HEADERS_MAX,
    SMTP_RECIPIENT_COMMANDS_MAX, SMTP_RECIPIENTS_MAX, SMTP_RECIPIENTS_REFUSED_MAX,
    SMTP_SESSION_TIMEOUT, SMTP_TEXT_LINE_MAX_BYTES, SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tabellarius_types::peer::{OriginalClient, Peer};
use tabellarius_types::utc::Rfc5322;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Up to where a message may come.
const READY: &str = "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n";
/// The codes of the replies to [`READY`], the greeting included.
const READY_CODES: [&str; 4] = ["220", "250", "250 2.1.0", "250 2.1.5"];
const STORED: &str = "250 2.0.0";

/// A message refused at its end, and a chunk refused at its own, whatever
/// comes next: they hold a line too long.
fn refused_message() -> String {
    format!("DATA\r\n{}\r\n.\r\n", "x".repeat(SMTP_TEXT_LINE_MAX_BYTES))
}

fn refused_chunk() -> String {
    let line = "x".repeat(SMTP_TEXT_LINE_MAX_BYTES);
    format!("BDAT {}\r\n{line}", line.len())
}

/// The codes that follow those of [`READY`].
#[track_caller]
fn after_ready(heard: &Heard) -> Vec<String> {
    let codes = heard.codes();
    let (ready, rest) = codes.split_at(READY_CODES.len());
    assert_eq!(ready, READY_CODES);
    rest.to_vec()
}

/// The code a line of a reply starts with, and its enhanced one.
fn code_of(line: &str) -> &str {
    &line[..9]
}

/// Reads what `peer` is answered up to `last`.
async fn read_until(peer: &mut DuplexStream, last: &str) -> String {
    let mut heard = String::new();
    let mut part = [0; 1 << 10];
    while !heard.contains(last) {
        let read = peer.read(&mut part).await.expect("read");
        assert!(read > 0, "closed before {last}: {heard}");
        heard += std::str::from_utf8(&part[..read]).expect("replies are text");
    }
    heard
}

/// The codes of the replies `peer` gets until the session is closed.
async fn codes_to_the_end(peer: &mut DuplexStream) -> Vec<String> {
    let mut heard = String::new();
    peer.read_to_string(&mut heard).await.expect("read");
    heard.lines().map(|line| code_of(line).to_owned()).collect()
}

/// More than a message may hold in memory.
fn large_text() -> String {
    "0123456789abcd\r\n".repeat(SPOOL_MEMORY_PER_MESSAGE_BYTES / 16 + 1)
}

/// The text of the one message stored.
#[track_caller]
fn text_of(heard: &Heard) -> &[u8] {
    let [message] = heard.delivered.as_slice() else {
        panic!("{:?}", heard.delivered);
    };
    &message.text
}

#[tokio::test]
async fn a_message_is_acknowledged_with_its_id_once_stored() {
    let scratch = Scratch::open("one-message").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (stream, codes) in [
        (
            "DATA\r\nSubject: a\r\n\r\n..b\r\n.\r\n",
            vec!["354", STORED],
        ),
        ("BDAT 18 LAST\r\nSubject: a\r\n\r\n.b\r\n", vec![STORED]),
        (
            "BDAT 1\r\nSBDAT 10\r\nubject: a\rBDAT 7 LAST\r\n\n\r\n.b\r\n",
            vec![STORED, STORED, STORED],
        ),
        (
            "BDAT 18\r\nSubject: a\r\n\r\n.b\r\nBDAT 0 LAST\r\n",
            vec![STORED, STORED],
        ),
    ] {
        let heard = stage.say(&format!("{READY}{stream}")).await;
        assert_eq!(after_ready(&heard), codes, "{stream}");
        assert!(text_of(&heard).starts_with(b"Subject: a\r\n\r\n.b\r\n"));
        let last = heard.lines.last().expect("a reply");
        assert!(last.contains("<id>"), "{last}");
        assert_eq!(heard.events, [Event::MessageStored]);
    }
}

#[tokio::test]
async fn nothing_is_acknowledged_before_the_delivery_has_answered() {
    let scratch = Scratch::open("commit").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let gate = tokio_util::sync::CancellationToken::new();
    *stage.delivery.gate.lock().unwrap() = Some(gate.clone());
    let (mut peer, stream) = tokio::io::duplex(1 << 16);
    let talk = async {
        let mut heard = vec![0; 1 << 16];
        peer.write_all(format!("{READY}DATA\r\na\r\n.\r\n").as_bytes())
            .await
            .expect("sent");
        let mut read = 0;
        while !heard[..read].windows(4).any(|part| part == b"354 ") {
            read += peer.read(&mut heard[read..]).await.expect("read");
        }
        // Every other task runs until it can do no more.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(stage.delivery.delivered.lock().unwrap().is_empty());
        let more = tokio::time::timeout(Duration::ZERO, peer.read(&mut heard)).await;
        assert!(more.is_err(), "acknowledged too early");
        // The peer does not wait: it is stored all the same, once.
        drop(peer);
        gate.cancel();
    };
    tokio::join!(stage.serve(stream, PEER), talk);
    assert_eq!(stage.delivery.delivered.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_command_out_of_order_changes_nothing() {
    let scratch = Scratch::open("order").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let heard = stage
        .say(
            "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\nNOOP\r\nRSET\r\n\
             EHLO a\r\nRCPT TO:<user01@example.org>\r\nDATA\r\nWHAT\r\n\
             MAIL FROM:<>\r\nDATA\r\nMAIL FROM:<other@example.net>\r\nHELP\r\nAUTH PLAIN\r\n\
             RCPT TO:<user01@example.org>\r\nMAIL FROM:<>\r\nWHAT\r\n\
             DATA\r\na\r\n.\r\nDATA\r\nQUIT\r\n",
        )
        .await;
    let expected = [
        "220",
        "503 5.5.1",
        "503 5.5.1",
        "503 5.5.1",
        "250 2.0.0",
        "250 2.2.0", //
        "250",
        "503 5.5.1",
        "503 5.5.1",
        "500 5.5.1", //
        "250 2.1.0",
        "503 5.5.1",
        "503 5.5.1",
        "502 5.5.1",
        "502 5.5.1", //
        "250 2.1.5",
        "503 5.5.1",
        "500 5.5.1", //
        "354",
        STORED,
        "503 5.5.1",
        "221 2.0.0",
    ];
    assert_eq!(heard.codes(), expected);
    assert_eq!(text_of(&heard), b"a\r\n");
    assert_eq!(heard.delivered[0].envelope.sender, None);
}

#[tokio::test]
async fn a_reset_and_a_second_hello_leave_nothing_of_a_transaction() {
    let scratch = Scratch::open("reset").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for afresh in ["RSET\r\n", "EHLO b\r\n", "HELO b\r\n"] {
        for begun in ["", "BDAT 1\r\na"] {
            let stream = format!(
                "{READY}{begun}{afresh}DATA\r\nMAIL FROM:<s@example.net>\r\nDATA\r\n\
                 RCPT TO:<user02@example.org>\r\nBDAT 1 LAST\r\nb"
            );
            let heard = stage.say(&stream).await;
            let codes = after_ready(&heard);
            let expected = ["503 5.5.1", "250 2.1.0", "503 5.5.1", "250 2.1.5", STORED];
            assert_eq!(codes[codes.len() - expected.len()..], expected);
            assert_eq!(text_of(&heard), b"b");
            let envelope = &heard.delivered[0].envelope;
            assert_eq!(envelope.sender.as_deref(), Some("s@example.net"));
            assert_eq!(envelope.recipients.len(), 1);
            assert_eq!(envelope.recipients[0].accounts, [account(2)]);
        }
    }
}

#[tokio::test]
async fn the_chunk_of_a_refused_bdat_is_read_and_is_no_command() {
    let scratch = Scratch::open("refused-bdat").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let heard = stage
        .say(
            "EHLO a\r\nBDAT 6\r\nQUIT\r\nMAIL FROM:<>\r\nBDAT 6 LAST\r\nQUIT\r\n\
             RCPT TO:<user01@example.org>\r\nBDAT 1\r\naDATA\r\nRCPT TO:<user02@example.org>\r\n\
             MAIL FROM:<>\r\nBDAT 1 LAST\r\nb",
        )
        .await;
    let expected = [
        "220",
        "250",
        "503 5.5.1",
        "250 2.1.0",
        "503 5.5.1",
        "250 2.1.5",
        STORED, //
        "503 5.5.1",
        "503 5.5.1",
        "503 5.5.1",
        STORED,
    ];
    assert_eq!(heard.codes(), expected);
    assert_eq!(text_of(&heard), b"ab");
}

/// A peer that sends its chunks without waiting, more of them than the
/// commands a session may waste.
#[tokio::test]
async fn the_chunks_after_one_that_was_refused_get_the_same_answer() {
    let scratch = Scratch::open("chunks-after").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let refused = format!("{READY}{}", refused_chunk());
    let more = "BDAT 6\r\nQUIT\r\n".repeat(SMTP_IDLE_COMMANDS_MAX + 1);
    let next = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nBDAT 1 LAST\r\nd";
    let heard = stage
        .say(&format!("{refused}{more}BDAT 1 LAST\r\nc{next}"))
        .await;
    let mut expected = vec!["554 5.6.0"; SMTP_IDLE_COMMANDS_MAX + 3];
    expected.extend(["250 2.1.0", "250 2.1.5", STORED]);
    assert_eq!(after_ready(&heard), expected);
    assert_eq!(text_of(&heard), b"d");
    assert_eq!(heard.events, [Event::MessageRefused, Event::MessageStored]);

    // Until the peer starts afresh.
    for afresh in ["RSET", "MAIL FROM:<>", "EHLO a", "HELO a"] {
        let heard = stage
            .say(&format!("{refused}{afresh}\r\nBDAT 1\r\na"))
            .await;
        let codes = after_ready(&heard);
        assert_eq!(codes.last().expect("a reply"), "503 5.5.1", "{afresh}");
    }

    // Nor after a message that did not come in chunks.
    let heard = stage
        .say(&format!("{READY}{}BDAT 1\r\na", refused_message()))
        .await;
    assert_eq!(after_ready(&heard), ["354", "554 5.6.0", "503 5.5.1"]);

    // As many bytes as any chunk nobody asked for, and empty ones are idle.
    let unwanted = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;
    let stream = format!("{refused}BDAT {}\r\nNOOP\r\n", unwanted + 1);
    let heard = stage.say(&stream).await;
    assert_eq!(after_ready(&heard), ["554 5.6.0"; 2]);
    assert_eq!(heard.events, [Event::MessageRefused, Event::TooManyBytes]);
    let empty = "BDAT 0\r\n".repeat(SMTP_IDLE_COMMANDS_MAX);
    let heard = stage.say(&format!("{refused}{empty}")).await;
    assert_eq!(heard.codes().last().expect("a reply"), "421 4.7.0");
    let expected = [Event::MessageRefused, Event::TooManyCommands];
    assert_eq!(heard.events, expected);
}

#[tokio::test]
async fn a_message_without_a_recipient_is_refused_as_they_were() {
    let scratch = Scratch::open("no-recipient").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let unknown = "RCPT TO:<nobody@example.org>\r\n";
    let later = "RCPT TO:<abuse@example.org>\r\n";
    for (recipients, code) in [
        ("", "503 5.5.1"),
        ("NOOP\r\n", "503 5.5.1"),
        (unknown, "554 5.5.1"),
        (later, "451 4.3.0"),
        (&format!("{later}{unknown}"), "451 4.3.0"),
        (&format!("{unknown}{later}"), "451 4.3.0"),
        // Refused by the parser.
        ("RCPT TO:<a b>\r\n", "554 5.5.1"),
        ("RCPT TO:user01\r\n", "554 5.5.1"),
        ("RCPT TO:<user01@example.org> UNHEARD=1\r\n", "554 5.5.1"),
        ("RCPT TO:<user01@example.org> NOTIFY=\r\n", "554 5.5.1"),
        (
            "RCPT TO:<user01@example.org> NOTIFY=DELAY NOTIFY=DELAY\r\n",
            "554 5.5.1",
        ),
        ("RCPT TO:<user01@example.org> CONNEG\r\n", "554 5.5.1"),
    ] {
        for data in ["DATA\r\n", "BDAT 6 LAST\r\nQUIT\r\n"] {
            let heard = stage
                .say(&format!(
                    "EHLO a\r\nMAIL FROM:<>\r\n{recipients}{data}NOOP\r\n"
                ))
                .await;
            let codes = heard.codes();
            assert_eq!(
                codes[codes.len() - 2..],
                [code, "250 2.0.0"],
                "{recipients}{data}"
            );
        }
    }
}

#[tokio::test]
async fn only_an_address_that_leads_to_an_open_account_is_taken() {
    let scratch = Scratch::open("recipients").await;
    let stage = Stage::new(scratch.store.spool().clone());
    const TAKEN: &str = "250 2.1.5";
    for (recipient, code, accounts, tag) in [
        ("user01@example.org", TAKEN, vec![1], None),
        ("user01@EXAMPLE.ORG", TAKEN, vec![1], None),
        ("\"user 01\"@example.org", TAKEN, vec![1], None),
        ("user01+Shop@example.org", TAKEN, vec![1], Some("Shop")),
        ("info@example.org", TAKEN, vec![2], None),
        ("team@example.org", TAKEN, vec![1, 2], None),
        ("user01@caf\u{e9}.example", TAKEN, vec![1], None),
        ("nobody@example.org", "550 5.1.1", vec![], None),
        ("closed@example.org", "550 5.2.1", vec![], None),
        ("abuse@example.org", "451 4.3.0", vec![], None),
        ("user01@example.net", "550 5.7.1", vec![], None),
        ("user01@[192.0.2.1]", "550 5.7.1", vec![], None),
        ("user01%example.net@example.org", "550 5.1.1", vec![], None),
        (
            "\"user01@example.org\"@example.net",
            "550 5.7.1",
            vec![],
            None,
        ),
        ("postmaster", "451 4.3.0", vec![], None),
    ] {
        let heard = stage
            .say(&format!(
                "EHLO a\r\nMAIL FROM:<> SMTPUTF8\r\nRCPT TO:<{recipient}>\r\nDATA\r\n.\r\n"
            ))
            .await;
        assert_eq!(heard.codes()[3], code, "{recipient}");
        let is_taken = code.starts_with('2');
        assert_eq!(heard.delivered.len(), usize::from(is_taken), "{recipient}");
        if is_taken {
            let expected = Recipient {
                address: recipient.to_owned(),
                tag: tag.map(str::to_owned),
                accounts: accounts.into_iter().map(account).collect(),
                notify: None,
                original: None,
            };
            assert_eq!(heard.delivered[0].envelope.recipients, [expected]);
        } else {
            let counted = if code.starts_with('5') {
                Event::RecipientRefused
            } else {
                Event::RecipientDeferred
            };
            assert_eq!(heard.events, [counted]);
        }
    }

    // Once the server has a domain, it has a postmaster.
    let found = found(&[1], AccountState::Suspended, None);
    stage.site.set("postmaster", None, found);
    let heard = stage
        .say("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<postmaster>\r\nDATA\r\n.\r\n")
        .await;
    assert_eq!(heard.delivered.len(), 1);
}

#[tokio::test]
async fn a_change_of_the_directory_is_seen_by_the_next_recipient() {
    let scratch = Scratch::open("directory").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let (mut peer, stream) = tokio::io::duplex(1 << 16);
    let talk = async {
        let mut heard = vec![0; 1 << 16];
        let mut answer = async |line: &str| {
            peer.write_all(line.as_bytes()).await.expect("sent");
            let read = peer.read(&mut heard).await.expect("read");
            String::from_utf8_lossy(&heard[..read]).into_owned()
        };
        answer("EHLO a\r\n").await;
        answer("MAIL FROM:<>\r\n").await;
        assert!(
            !answer("RCPT TO:<user01@example.org>\r\n")
                .await
                .contains("550")
        );
        stage.site.addresses.lock().unwrap().clear();
        let refused = answer("RCPT TO:<user01@example.org>\r\n").await;
        assert!(refused.contains("550 5.7.1"), "{refused}");
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);
}

#[tokio::test]
async fn one_message_leads_to_every_account_of_its_recipients() {
    let scratch = Scratch::open("accounts").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let heard = stage
        .say(&format!(
            "{READY}RCPT TO:<user01+Shop@example.org>\r\nRCPT TO:<user02@example.org>\r\n\
             RCPT TO:<team@example.org>\r\nDATA\r\n.\r\n"
        ))
        .await;
    let expected = ["250 2.1.5", "250 2.1.5", "250 2.1.5", "354", STORED];
    assert_eq!(after_ready(&heard), expected);
    let [message] = heard.delivered.as_slice() else {
        panic!("one message: {:?}", heard.delivered);
    };
    let recipients = message.envelope.recipients.iter();
    let recipients: Vec<_> = recipients
        .map(|to| (&*to.address, to.tag.as_deref(), &*to.accounts))
        .collect();
    let (first, second) = (account(1), account(2));
    let taken = [
        ("user01@example.org", None, &[first][..]),
        ("user01+Shop@example.org", Some("Shop"), &[first]),
        ("user02@example.org", None, &[second]),
        ("team@example.org", None, &[first, second]),
    ];
    assert_eq!(recipients, taken);
    assert_eq!(message.envelope.only_account(), None);
}

/// A peer that names nobody we know has no question of the DNS asked for it.
#[tokio::test]
async fn the_sender_is_checked_once_at_the_first_recipient_taken() {
    let scratch = Scratch::open("checked").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let from = "MAIL FROM:<ann@example.net>\r\n";
    let nobody = "RCPT TO:<nobody@example.org>\r\nRCPT TO:<abuse@example.org>\r\n\
                  RCPT TO:<user01@example.net>\r\nRCPT TO:<closed@example.org>\r\n";
    let hello = "EHLO mx.example.net\r\n";
    let probes = format!("{hello}{from}RSET\r\n{from}{nobody}DATA\r\nRSET\r\n{from}");
    stage.say(&probes).await;
    assert!(stage.site.checked.lock().unwrap().is_empty());

    let to = "RCPT TO:<user01@example.org>\r\n";
    let two =
        format!("{hello}{from}{nobody}{to}{to}DATA\r\n.\r\nMAIL FROM:<>\r\n{to}DATA\r\n.\r\n");
    let heard = stage.say(&two).await;
    assert_eq!(heard.delivered.len(), 2);
    assert!(
        heard
            .delivered
            .iter()
            .all(|mail| mail.tls_version.is_none())
    );
    let client = OriginalClient {
        address: Some(PEER),
        helo: Some("mx.example.net".to_owned()),
    };
    let expected = [
        (client.clone(), Some("ann@example.net".to_owned())),
        (client, None),
    ];
    assert_eq!(*stage.site.checked.lock().unwrap(), expected);
}

#[tokio::test]
async fn a_recipient_past_the_limit_is_asked_for_again() {
    let scratch = Scratch::open("many-recipients").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // The accounts an Alias leads to are not what counts.
    for recipient in ["user01@example.org", "team@example.org"] {
        let recipients = format!("RCPT TO:<{recipient}>\r\n").repeat(SMTP_RECIPIENTS_MAX + 2);
        let heard = stage
            .say(&format!(
                "EHLO a\r\nMAIL FROM:<>\r\n{recipients}DATA\r\n.\r\n"
            ))
            .await;
        let codes = heard.codes();
        let of = |code: &str| codes.iter().filter(|heard| *heard == code).count();
        assert_eq!(of("250 2.1.5"), SMTP_RECIPIENTS_MAX);
        assert_eq!(of("452 4.5.3"), 2);
        let taken = &heard.delivered[0].envelope.recipients;
        assert_eq!(taken.len(), SMTP_RECIPIENTS_MAX);
    }

    let recipient = "RCPT TO:<user01@example.org>\r\n";
    let recipients = recipient.repeat(SMTP_RECIPIENT_COMMANDS_MAX + 1);
    let heard = stage
        .say(&format!("EHLO a\r\nMAIL FROM:<>\r\n{recipients}NOOP\r\n"))
        .await;
    assert_eq!(heard.codes().last().expect("a reply"), "421 4.7.0");
    assert_eq!(heard.codes().len(), 3 + SMTP_RECIPIENT_COMMANDS_MAX + 1);
    assert_eq!(heard.events.last(), Some(&Event::TooManyCommands));
}

#[tokio::test]
async fn guessing_addresses_costs_the_session() {
    let scratch = Scratch::open("guessing").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for refused in [
        "RCPT TO:<nobody@example.org>\r\n",
        "RCPT TO:<user01@example.net>\r\n",
        "RCPT TO:<caf\u{e9}@example.org>\r\n",
        "RCPT TO:<>\r\n",
    ] {
        // Whatever comes between two guesses.
        let guess = format!("RSET\r\nMAIL FROM:<>\r\n{refused}");
        let guesses = guess.repeat(SMTP_RECIPIENTS_REFUSED_MAX + 1);
        let heard = stage.say(&format!("EHLO a\r\n{guesses}NOOP\r\n")).await;
        let codes = heard.codes();
        assert_eq!(codes.last().expect("a reply"), "421 4.7.0", "{refused}");
        let of_refusals = codes
            .iter()
            .filter(|code| code.starts_with("55") || code.starts_with("501"));
        assert_eq!(of_refusals.count(), SMTP_RECIPIENTS_REFUSED_MAX);
        assert_eq!(heard.events.last(), Some(&Event::TooManyRefusedRecipients));
        // Those of other servers are no guesses.
        let is_unknown = refused.contains("nobody");
        assert_eq!(stage.server.guesses.counted(), usize::from(is_unknown));
        stage.clock.elapse(SMTP_GUESSES_PERIOD);
    }
}

const UNKNOWN: &str = "RCPT TO:<nobody@example.org>\r\n";
const KNOWN: &str = "RCPT TO:<user01@example.org>\r\n";

/// Many senders may share the address of who guesses: nothing but an unknown
/// recipient waits for its reply.
#[tokio::test(start_paused = true)]
async fn an_unknown_recipient_waits_once_its_address_named_too_many() {
    let scratch = Scratch::open("guesses").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let guess = format!("EHLO a\r\nMAIL FROM:<>\r\n{UNKNOWN}");
    // In a session each: the address is what counts.
    for _ in 0..SMTP_GUESSES_MAX {
        let (heard, given) = timed(&stage, stage.say(&guess)).await;
        assert_eq!(heard.codes()[3], "550 5.1.1");
        assert_eq!(heard.events, [Event::RecipientRefused]);
        assert_eq!(given, Duration::ZERO);
    }

    let (lines, _guards) = Lines::capture();
    let (mut peer, stream) = tokio::io::duplex(1 << 16);
    let foreign = "RCPT TO:<user01@example.net>\r\n";
    let message = format!("MAIL FROM:<>\r\n{KNOWN}DATA\r\na\r\n.\r\n");
    let sent = format!(
        "EHLO a\r\n{message}MAIL FROM:<>\r\n{KNOWN}{foreign}{UNKNOWN}{KNOWN}{UNKNOWN}\
         DATA\r\nb\r\n.\r\n{message}QUIT\r\n"
    );
    let now = || stage.clock.monotonic();
    let talk = async {
        let start = now();
        peer.write_all(sent.as_bytes()).await.expect("sent");
        // All there is to say before is said before.
        read_until(&mut peer, "550 5.7.1").await;
        assert_eq!(now(), start);
        let heard = read_until(&mut peer, "550 5.1.1").await;
        assert!(heard.starts_with("550 5.1.1"), "{heard}");
        let first = now() - start;
        let codes = codes_to_the_end(&mut peer).await;
        assert_eq!(codes[..2], ["550 5.1.1", "354 Send "]);
        assert_eq!(codes.last().expect("a reply"), "221 2.0.0");
        [first, now() - start]
    };
    let session = async { tokio::join!(stage.serve(stream, PEER), talk) };
    let (((), [first, both]), _) = timed(&stage, session).await;
    let slack = Duration::from_secs(1);
    assert!(first.abs_diff(SMTP_GUESS_WAIT) <= slack, "{first:?}");
    assert!(both.abs_diff(2 * SMTP_GUESS_WAIT) <= 2 * slack, "{both:?}");
    assert_eq!(stage.delivery.delivered.lock().unwrap().len(), 3);
    let events = std::mem::take(&mut *stage.site.events.lock().unwrap());
    let waits = events
        .iter()
        .filter(|event| **event == Event::TooManyUnknownRecipients);
    assert_eq!(waits.count(), 2, "{events:?}");
    // The three messages, and nothing about who guesses.
    let logged = lines.take();
    let is_of_message = |line: &str| line.contains("message stored");
    assert_eq!(logged.lines().count(), 3, "{logged}");
    assert!(logged.lines().all(is_of_message), "{logged}");

    stage.clock.elapse(SMTP_GUESSES_PERIOD);
    let (heard, given) = timed(&stage, stage.say(&guess)).await;
    assert_eq!(heard.codes()[3], "550 5.1.1");
    assert_eq!(given, Duration::ZERO);
}

/// More than a read of commands comes while a reply waits.
#[tokio::test(start_paused = true)]
async fn what_the_peer_sends_during_a_wait_is_answered_after_it() {
    let scratch = Scratch::open("guess-ahead").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let commands = KNOWN.repeat(3 * SESSION_READ_BUFFER_BYTES as usize / KNOWN.len());
    let sent = format!("EHLO a\r\nMAIL FROM:<>\r\n{UNKNOWN}{commands}DATA\r\na\r\n.\r\nQUIT\r\n");
    let at_once = stage.say(&sent).await;
    assert_eq!(at_once.codes().last().expect("a reply"), "221 2.0.0");
    stage.use_up_guesses(PEER).await;
    for size in [1, 100, sent.len()] {
        let (mut peer, stream) = tokio::io::duplex(1 << 16);
        let talk = async {
            for part in sent.as_bytes().chunks(size) {
                peer.write_all(part).await.expect("sent");
                tokio::task::yield_now().await;
            }
            let mut heard = Vec::new();
            peer.read_to_end(&mut heard).await.expect("read");
            heard
        };
        let ((), heard) = tokio::join!(stage.serve(stream, PEER), talk);
        let heard = stage.gather(heard);
        assert_eq!(heard.lines, at_once.lines, "{size}");
        assert_eq!(heard.delivered, at_once.delivered, "{size}");
    }
}

/// The silence tells a guesser enough, so leaving must not end the wait.
#[tokio::test(start_paused = true)]
async fn who_leaves_during_a_wait_keeps_its_place_until_it_is_over() {
    const LEFT: Duration = Duration::from_secs(5);
    let scratch = Scratch::open("guess-left").await;
    let guess = format!("EHLO a\r\nMAIL FROM:<>\r\n{UNKNOWN}");
    let slack = Duration::from_secs(1);
    for closes_whole in [true, false] {
        for stops in [true, false] {
            let stage = Stage::new(scratch.store.spool().clone());
            stage.use_up_guesses(PEER).await;
            let (mut peer, stream) = tokio::io::duplex(1 << 16);
            let talk = async {
                peer.write_all(guess.as_bytes()).await.expect("sent");
                read_until(&mut peer, "250 2.1.0").await;
                let kept = if closes_whole {
                    drop(peer);
                    None
                } else {
                    peer.shutdown().await.expect("closed");
                    Some(peer)
                };
                tokio::time::sleep(LEFT).await;
                if stops {
                    stage.goodbye.cancel();
                }
                match kept {
                    Some(mut peer) => codes_to_the_end(&mut peer).await,
                    None => Vec::new(),
                }
            };
            let session = async { tokio::join!(stage.serve(stream, PEER), talk) };
            let (((), codes), given) = timed(&stage, session).await;
            let shown = format!("{closes_whole} {stops}: {given:?}");
            let (last, expected) = if stops {
                ("421 4.3.2", LEFT)
            } else {
                ("550 5.1.1", SMTP_GUESS_WAIT)
            };
            assert!(given.abs_diff(expected) <= slack, "{shown}");
            let last = (!closes_whole).then_some(last);
            assert_eq!(codes, Vec::from_iter(last), "{shown}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_wait_ends_with_the_session() {
    const TOLD: Duration = Duration::from_secs(5);
    let scratch = Scratch::open("guess-ends").await;
    let guess = format!("EHLO a\r\nMAIL FROM:<>\r\n{UNKNOWN}");
    let slack = Duration::from_secs(2);
    let waiting = async |stage: &Stage| {
        stage.use_up_guesses(PEER).await;
        let (mut peer, stream) = tokio::io::duplex(1 << 16);
        peer.write_all(guess.as_bytes()).await.expect("sent");
        (peer, stream)
    };

    let stage = Stage::new(scratch.store.spool().clone());
    let (mut peer, stream) = waiting(&stage).await;
    let talk = async {
        read_until(&mut peer, "250 2.1.0").await;
        tokio::time::sleep(TOLD).await;
        stage.goodbye.cancel();
        codes_to_the_end(&mut peer).await
    };
    let session = async { tokio::join!(stage.serve(stream, PEER), talk) };
    let (((), codes), given) = timed(&stage, session).await;
    assert_eq!(codes, ["421 4.3.2"]);
    assert!(given <= TOLD + SMTP_LINGER + slack, "{given:?}");

    // The session is over first.
    let stage = Stage::new(scratch.store.spool().clone());
    let (mut peer, stream) = waiting(&stage).await;
    let talk = async {
        read_until(&mut peer, "550 5.1.1").await;
        // The commands that come in time, to where half a wait is left.
        let pause = SMTP_COMMAND_TIMEOUT / 2;
        let mut left = SMTP_SESSION_TIMEOUT - SMTP_GUESS_WAIT * 3 / 2;
        while left > Duration::ZERO {
            tokio::time::sleep(left.min(pause)).await;
            left = left.saturating_sub(pause);
            peer.write_all(b"NOOP\r\n").await.expect("sent");
            read_until(&mut peer, STORED).await;
        }
        let again = format!("RSET\r\nMAIL FROM:<>\r\n{UNKNOWN}");
        peer.write_all(again.as_bytes()).await.expect("sent");
        read_until(&mut peer, "250 2.1.0").await;
        codes_to_the_end(&mut peer).await
    };
    let ((), codes) = tokio::join!(stage.serve(stream, PEER), talk);
    assert_eq!(codes, ["421 4.4.2"]);
    let events = stage.site.events.lock().unwrap();
    assert_eq!(events.last(), Some(&Event::TimedOut));
}

#[tokio::test]
async fn commands_that_bring_no_message_have_a_limit() {
    let scratch = Scratch::open("idle-commands").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (idle, code) in [
        ("NOOP\r\n", "250 2.0.0"),
        ("WHAT\r\n", "500 5.5.1"),
        ("RSET\r\n", "250 2.2.0"),
        ("RCPT TO:<user01@example.org>\r\n", "503 5.5.1"),
        ("BDAT 1\r\na", "503 5.5.1"),
    ] {
        let heard = stage.say(&idle.repeat(SMTP_IDLE_COMMANDS_MAX + 2)).await;
        let codes = heard.codes();
        assert_eq!(
            codes[1..=SMTP_IDLE_COMMANDS_MAX],
            vec![code; SMTP_IDLE_COMMANDS_MAX]
        );
        assert_eq!(codes[SMTP_IDLE_COMMANDS_MAX + 1..], ["421 4.7.0"]);
    }
    // One was `EHLO`, and one was `MAIL`.
    let idle_left = SMTP_IDLE_COMMANDS_MAX - 2;
    for (start, idle) in [
        (READY.to_owned(), "BDAT 0\r\n"),
        (
            format!("{READY}BDAT 1\r\na"),
            "RCPT TO:<user01@example.org>\r\n",
        ),
        ("EHLO a\r\nMAIL FROM:<>\r\n".to_owned(), "BDAT 1\r\na"),
        (
            "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<abuse@example.org>\r\n".to_owned(),
            "BDAT 1\r\na",
        ),
    ] {
        // A session that has used up its idle commands may still say goodbye.
        for (last, code) in [(idle, "421 4.7.0"), ("QUIT\r\n", "221 2.0.0")] {
            let heard = stage
                .say(&format!("{start}{}{last}", idle.repeat(idle_left)))
                .await;
            let codes = heard.codes();
            assert_eq!(codes.last().expect("a reply"), code, "{start}{idle}");
            let before = codes[codes.len() - 2].as_str();
            assert_ne!(before, "421 4.7.0", "{start}{idle}");
        }
    }

    // A session that brings messages goes on.
    let message = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n";
    let messages = message.repeat(SMTP_IDLE_COMMANDS_MAX);
    let heard = stage.say(&format!("EHLO a\r\n{messages}QUIT\r\n")).await;
    assert_eq!(heard.delivered.len(), SMTP_IDLE_COMMANDS_MAX);
    assert_eq!(heard.codes().last().expect("a reply"), "221 2.0.0");
}

#[tokio::test]
async fn the_largest_message_is_the_one_in_force_at_mail() {
    let scratch = Scratch::open("size").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let heard = stage.say("EHLO a\r\n").await;
    assert!(
        heard.lines.contains(&format!("250-SIZE {MAX_SIZE}")),
        "{heard:?}"
    );

    let of_size = |size: usize| {
        let lines = "0123456789abcdef0123456789abcde\r\n".repeat(size / 33);
        let rest = size - lines.len();
        format!("{lines}{}\r\n", "x".repeat(rest - 2))
    };
    for (size, code) in [
        (MAX_SIZE, STORED),
        (MAX_SIZE + 1, "552 5.3.4"),
        (100 * MAX_SIZE, "552 5.3.4"),
    ] {
        let text = of_size(size);
        for sent in [
            format!("DATA\r\n{text}.\r\n"),
            format!("BDAT {size} LAST\r\n{text}"),
            format!(
                "BDAT 1\r\n{}BDAT {} LAST\r\n{}",
                &text[..1],
                size - 1,
                &text[1..]
            ),
        ] {
            let heard = stage.say(&format!("{READY}{sent}QUIT\r\n")).await;
            let codes = after_ready(&heard);
            assert_eq!(codes[codes.len() - 2..], [code, "221 2.0.0"], "{size}");
            let stored: Vec<_> = heard
                .delivered
                .iter()
                .map(|message| message.text.len())
                .collect();
            let expected = if code == STORED { vec![size] } else { vec![] };
            assert_eq!(stored, expected);
        }
        let announced = format!("EHLO a\r\nMAIL FROM:<> SIZE={size}\r\n");
        let heard = stage.say(&announced).await;
        if code == STORED {
            assert_eq!(heard.codes()[2], "250 2.1.0", "{size}");
            assert_eq!(heard.events, []);
        } else {
            assert_eq!(heard.codes()[2], code, "{size}");
            assert_eq!(heard.events, [Event::MessageRefused]);
        }
    }

    let (mut peer, stream) = tokio::io::duplex(1 << 16);
    let talk = async {
        let mut heard = vec![0; 1 << 16];
        peer.write_all(READY.as_bytes()).await.expect("sent");
        let mut read = 0;
        while !heard[..read].windows(9).any(|part| part == b"250 2.1.5") {
            read += peer.read(&mut heard[read..]).await.expect("read");
        }
        *stage.site.max_message_size.lock().unwrap() = 1;
        peer.write_all(b"DATA\r\nab\r\n.\r\nMAIL FROM:<> SIZE=2\r\nQUIT\r\n")
            .await
            .expect("sent");
        let mut heard = String::new();
        peer.read_to_string(&mut heard).await.expect("read");
        assert!(heard.contains(STORED), "{heard}");
        assert!(heard.contains("552 5.3.4"), "{heard}");
    };
    tokio::join!(stage.serve(stream, PEER), talk);
}

#[tokio::test]
async fn a_message_without_end_is_answered_and_closed() {
    let scratch = Scratch::open("endless").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let block = [b"0123456789abcd\r\n".repeat(4 * 1024)].concat();
    let mut reads = vec![READY.as_bytes(), b"DATA\r\n\r\n"];
    let blocks = (MAX_SIZE + SMTP_EXCESS_BYTES_MAX) / block.len() + 1;
    reads.extend(std::iter::repeat_n(block.as_slice(), blocks));
    reads.push(b".\r\nNOOP\r\n");
    let heard = stage.hear(&reads, false).await;
    assert_eq!(after_ready(&heard), ["354", "552 5.3.4"]);
    assert_eq!(heard.events, [Event::MessageRefused, Event::TooManyBytes]);

    // A chunk says its size before.
    for size in [MAX_SIZE + SMTP_EXCESS_BYTES_MAX + 1, usize::MAX] {
        let heard = stage.say(&format!("{READY}BDAT {size}\r\nNOOP\r\n")).await;
        assert_eq!(after_ready(&heard), ["552 5.3.4"]);
        assert_eq!(heard.events, [Event::MessageRefused, Event::TooManyBytes]);
    }
    let unwanted = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;
    let heard = stage
        .say(&format!("BDAT {}\r\nNOOP\r\n", unwanted + 1))
        .await;
    assert_eq!(heard.codes(), ["220", "503 5.5.1"]);
    assert_eq!(heard.events, [Event::TooManyBytes]);
    let stream = format!("BDAT 1\r\naBDAT {unwanted}\r\nNOOP\r\n");
    assert_eq!(
        stage.say(&stream).await.codes(),
        ["220", "503 5.5.1", "503 5.5.1"]
    );
}

#[tokio::test]
async fn a_message_with_a_line_too_long_is_refused_at_its_end() {
    let scratch = Scratch::open("long-text-line").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let longest = "x".repeat(SMTP_TEXT_LINE_MAX_BYTES - 2);
    *stage.site.max_message_size.lock().unwrap() = 2 * SMTP_TEXT_LINE_MAX_BYTES;
    for (text, code) in [
        (longest.clone(), STORED),
        (format!("{longest}x"), "554 5.6.0"),
    ] {
        let heard = stage
            .say(&format!("{READY}DATA\r\n{text}\r\n.\r\nNOOP\r\n"))
            .await;
        assert_eq!(after_ready(&heard), ["354", code, "250 2.0.0"]);
        let refusal = "554 5.6.0 The message has a line too long";
        let is_told = heard.lines.iter().any(|line| line == refusal);
        assert_eq!(is_told, code != STORED, "{:?}", heard.lines);
    }
}

/// The end of such a message, or line, may never come, and what follows it
/// may be a command for one server and not for the next.
#[tokio::test(start_paused = true)]
async fn a_bare_cr_or_lf_is_answered_at_once_and_closes() {
    let scratch = Scratch::open("malformed").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let too_long = "x".repeat(SMTP_TEXT_LINE_MAX_BYTES);
    *stage.site.max_message_size.lock().unwrap() = 2 * SMTP_TEXT_LINE_MAX_BYTES;
    for (sent, codes) in [
        ("DATA\r\na\rb".to_owned(), vec!["354", "554 5.6.0"]),
        ("DATA\r\na\n".to_owned(), vec!["354", "554 5.6.0"]),
        ("DATA\r\n\n".to_owned(), vec!["354", "554 5.6.0"]),
        ("DATA\r\na\r\r\n.\r\n".to_owned(), vec!["354", "554 5.6.0"]),
        ("DATA\r\n.\rb".to_owned(), vec!["354", "554 5.6.0"]),
        // Refused already for another reason, which the end would tell.
        (format!("DATA\r\n{too_long}\n"), vec!["354", "554 5.6.0"]),
        ("BDAT 1000\r\na\n".to_owned(), vec!["554 5.6.0"]),
        (
            "BDAT 2\r\na\rBDAT 1\r\nb".to_owned(),
            vec![STORED, "554 5.6.0"],
        ),
        // The CR has nothing after it.
        ("BDAT 2 LAST\r\na\r".to_owned(), vec!["554 5.6.0"]),
    ] {
        let sent = format!("{READY}{sent}");
        // The peer waits: only the server can end the session.
        let heard = stage.hear(&[sent.as_bytes()], true).await;
        assert_eq!(after_ready(&heard), codes, "{sent:?}");
        let refusal = "554 5.6.0 The message has a bare CR or a bare LF";
        assert_eq!(heard.lines.last().expect("a reply"), refusal, "{sent:?}");
        let expected = [Event::MessageRefused, Event::InvalidFraming];
        assert_eq!(heard.events, expected, "{sent:?}");
        assert_eq!(heard.delivered, []);
        let more = stage.say(&format!("{sent}x\r\n.\r\nNOOP\r\n")).await;
        assert_eq!(more, heard, "{sent:?}");
        assert_eq!(scratch.store.spool().memory_in_use(), 0);
    }
}

#[tokio::test]
async fn a_message_that_goes_in_circles_is_refused() {
    let scratch = Scratch::open("loop").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    for (hops, code) in [
        (SMTP_RECEIVED_HEADERS_MAX, STORED),
        (SMTP_RECEIVED_HEADERS_MAX + 1, "554 5.4.6"),
    ] {
        let headers = "Received: from a by b; now\r\n".repeat(hops);
        let heard = stage
            .say(&format!("{READY}DATA\r\n{headers}\r\nReceived: c\r\n.\r\n"))
            .await;
        assert_eq!(after_ready(&heard), ["354", code]);
    }
}

/// The bytes that go nowhere are allowed for again once a message was stored.
#[tokio::test]
async fn unwanted_chunks_are_read_again_after_a_message() {
    let scratch = Scratch::open("unwanted").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let unwanted = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;
    let (peer, stream) = tokio::io::duplex(1 << 16);
    let (mut heard, mut said) = tokio::io::split(peer);
    let talk = async {
        let announced = format!("BDAT {unwanted}\r\n");
        said.write_all(announced.as_bytes()).await.expect("sent");
        let block = vec![b'a'; 1 << 16];
        let mut left = unwanted;
        while left > 0 {
            let part = left.min(block.len());
            said.write_all(&block[..part]).await.expect("sent");
            left -= part;
        }
        let rest = format!("{READY}DATA\r\n.\r\nBDAT {unwanted}\r\n");
        said.write_all(rest.as_bytes()).await.expect("sent");
        said.shutdown().await.expect("closed");
    };
    let listen = async {
        let mut replies = String::new();
        heard.read_to_string(&mut replies).await.expect("read");
        replies
    };
    let ((), (), replies) = tokio::join!(stage.serve(stream, PEER), talk, listen);
    assert!(replies.contains(STORED), "{replies}");
    let events = stage.site.events.lock().unwrap();
    assert_eq!(*events, [Event::MessageStored], "not closed: {replies}");
}

/// A message is not kept for the refusal at its end.
#[tokio::test]
async fn a_refused_message_gives_its_memory_back_before_its_end() {
    let scratch = Scratch::open("not-kept").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let spool = scratch.store.spool();
    let received = "Received: a\r\n".repeat(SMTP_RECEIVED_HEADERS_MAX + 1);
    for (max_size, rest, code) in [
        (MAX_SIZE, "a\r\n".repeat(MAX_SIZE / 3 + 1), "552 5.3.4"),
        (1 << 16, received, "554 5.4.6"),
        (
            1 << 20,
            format!("{}\r\n", "x".repeat(SMTP_TEXT_LINE_MAX_BYTES)),
            "554 5.6.0",
        ),
    ] {
        *stage.site.max_message_size.lock().unwrap() = max_size;
        let (mut peer, stream) = tokio::io::duplex(1 << 16);
        let talk = async {
            // The session is in this task: it takes what was sent, in memory
            // alone, before many turns are over.
            let sent = async |peer: &mut tokio::io::DuplexStream, text: &str| {
                peer.write_all(text.as_bytes()).await.expect("sent");
                for _ in 0..1_000 {
                    tokio::task::yield_now().await;
                }
                spool.memory_in_use()
            };
            let start = format!("{READY}DATA\r\nX: a\r\n");
            assert!(sent(&mut peer, &start).await > 0);
            assert_eq!(sent(&mut peer, &rest).await, 0, "{code}");
            peer.write_all(b".\r\nQUIT\r\n").await.expect("sent");
            let mut heard = String::new();
            peer.read_to_string(&mut heard).await.expect("read");
            assert!(heard.contains(code), "{heard}");
        };
        tokio::join!(stage.serve(stream, PEER), talk);
    }
}

/// `VRFY` and `EXPN` say the same of every address.
#[tokio::test]
async fn no_command_but_a_message_tells_which_addresses_exist() {
    let scratch = Scratch::open("verify").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (verb, code) in [("VRFY", "252 2.5.0"), ("EXPN", "502 5.5.1")] {
        let mut replies = Vec::new();
        for address in ["user01@example.org", "nobody@example.org", "a@example.net"] {
            let stream = format!("EHLO a\r\n{verb} {address}\r\n{verb} <{address}>\r\n");
            let heard = stage.say(&stream).await;
            let codes = heard.codes();
            assert_eq!([&codes[2], &codes[3]], [code, code], "{verb} {address}");
            replies.push(heard);
        }
        assert!(replies.windows(2).all(|pair| pair[0] == pair[1]), "{verb}");
    }
}

#[tokio::test]
async fn parameters_are_checked_and_go_with_the_message() {
    let scratch = Scratch::open("parameters").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (command, code) in [
        ("MAIL FROM:<> BODY=BINARYMIME", "555 5.5.4"),
        ("MAIL FROM:<> UNHEARD=1", "555 5.5.4"),
        ("MAIL FROM:<> REQUIRETLS", "555 5.5.4"),
        ("MAIL FROM:<> AUTH=<>", "555 5.5.4"),
        ("MAIL FROM:<> MT-PRIORITY=3", "555 5.5.4"),
        ("MAIL FROM:<> HOLDFOR=10", "555 5.5.4"),
        ("MAIL FROM:<> HOLDUNTIL=2026-12-06T00:00:00Z", "555 5.5.4"),
        ("MAIL FROM:<> BY=10;N", "555 5.5.4"),
        ("MAIL FROM:<> TRANSID=<a@example.net>", "555 5.5.4"),
        ("MAIL FROM:<> SOLICIT=net.example:ADV", "555 5.5.4"),
        ("MAIL FROM:<> MTRK=YWJj", "555 5.5.4"),
        ("MAIL FROM:<> SIZE=1 SIZE=1", "501 5.5.4"),
        ("MAIL FROM:<> RET=ALL", "501 5.5.4"),
        ("MAIL FROM:<a@b@c>", "501 5.1.7"),
        ("MAIL FROM:<caf\u{e9}@example.net>", "550 5.6.7"),
        ("MAIL FROM:<caf\u{e9}@example.net> SMTPUTF8", "250 2.1.0"),
        ("MAIL FROM:<> BODY=7BIT", "250 2.1.0"),
    ] {
        let heard = stage.say(&format!("EHLO a\r\n{command}\r\n")).await;
        assert_eq!(heard.codes()[2], code, "{command}");
    }
    for (command, code) in [
        ("RCPT TO:<user01@example.org> UNHEARD=1", "555 5.5.4"),
        (
            "RCPT TO:<user01@example.org> RRVS=2026-12-06T00:00:00Z",
            "555 5.5.4",
        ),
        ("RCPT TO:<user01@example.org> CONNEG", "555 5.5.4"),
        (
            "RCPT TO:<user01@example.org> NOTIFY=NEVER,DELAY",
            "501 5.5.4",
        ),
        ("RCPT TO:<user01@caf\u{e9}.example>", "553 5.6.7"),
    ] {
        let heard = stage
            .say(&format!("EHLO a\r\nMAIL FROM:<>\r\n{command}\r\n"))
            .await;
        assert_eq!(heard.codes()[3], code, "{command}");
    }

    let heard = stage
        .say(
            "EHLO a\r\nMAIL FROM:<\"a b\"@example.net> RET=HDRS ENVID=a+20b\r\n\
             RCPT TO:<user01@example.org> NOTIFY=NEVER\r\n\
             RCPT TO:<user01@example.org> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;c+2Bd@example.net\r\n\
             DATA\r\n.\r\n\
             MAIL FROM:<> RET=FULL\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n",
        )
        .await;
    let [first, second] = heard.delivered.as_slice() else {
        panic!("{heard:?}");
    };
    let envelope = &first.envelope;
    assert_eq!(envelope.sender.as_deref(), Some("\"a b\"@example.net"));
    assert_eq!(envelope.returned, Some(Returned::Headers));
    assert_eq!(envelope.id.as_deref(), Some("a b"));
    let [never, sometimes] = envelope.recipients.as_slice() else {
        panic!("{envelope:?}");
    };
    let notify = |success, failure, delay| {
        Some(Notify {
            success,
            failure,
            delay,
        })
    };
    assert_eq!(never.notify, notify(false, false, false));
    assert_eq!(sometimes.notify, notify(true, false, true));
    let original = OriginalRecipient {
        kind: "rfc822".to_owned(),
        address: "c+d@example.net".to_owned(),
    };
    assert_eq!(sometimes.original.as_ref(), Some(&original));
    assert_eq!(second.envelope.returned, Some(Returned::Full));
    assert_eq!(second.envelope.id, None);
}

#[tokio::test]
async fn the_server_offers_what_it_does_and_names_the_mail_host() {
    let scratch = Scratch::open("ehlo").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let heard = stage.say("EHLO a\r\nHELO a\r\n").await;
    let (greeting, rest) = heard.lines.split_first().expect("a greeting");
    assert!(greeting.starts_with(&format!("220 {MAIL_HOST} ")));
    let (first, offered) = rest.split_first().expect("a reply");
    assert_eq!(first, &format!("250-{MAIL_HOST}"));
    let (helo, offered) = offered.split_last().expect("a reply to HELO");
    assert_eq!(helo, &format!("250 {MAIL_HOST}"));
    let mut offered: Vec<_> = offered.iter().map(|line| &line[4..]).collect();
    offered.sort_unstable();
    let size = format!("SIZE {MAX_SIZE}");
    let expected = [
        "8BITMIME",
        "CHUNKING",
        "DSN",
        "ENHANCEDSTATUSCODES",
        "PIPELINING",
        &size,
        "SMTPUTF8",
        "STARTTLS",
    ];
    assert_eq!(offered, expected);
}

#[tokio::test]
async fn a_command_line_may_use_every_extension_and_no_more() {
    let scratch = Scratch::open("long-line").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // RFC 3461 (section 4.2) has the longest one: an address of the longest
    // form, and its original of as many as 500 characters.
    let original = format!("rfc822;{}@example.net", "a".repeat(480));
    let local_part = "b".repeat(64);
    let domain = format!("{}.example.org", ["c"; 85].join("."));
    let line = format!(
        "RCPT TO:<{local_part}@{domain}> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT={original}\r\n"
    );
    let heard = stage
        .say(&format!("EHLO a\r\nMAIL FROM:<>\r\n{line}"))
        .await;
    assert_eq!(
        heard.codes()[3],
        "550 5.7.1",
        "read, and not of this server"
    );
    let heard = stage
        .say(&format!("NOOP {}\r\nNOOP\r\n", "a".repeat(2_000)))
        .await;
    assert_eq!(heard.codes(), ["220", "500 5.5.2", "250 2.0.0"]);
}

#[tokio::test]
async fn the_received_header_tells_the_peer_from_the_server() {
    let scratch = Scratch::open("received").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let date = Rfc5322(NOW_UNIX_MS).to_string();
    for (hello, mail, from, transport) in [
        ("HELO a.example", "", "a.example", "SMTP"),
        ("EHLO [192.0.2.7]", "", "[192.0.2.7]", "ESMTP"),
        ("EHLO a", " SMTPUTF8", "a", "UTF8SMTP"),
        (
            "EHLO b ([198.51.100.1]) by mail.example.org; now",
            "",
            "b??[198.51.100.1]??by?mail.example.org??now",
            "ESMTP",
        ),
    ] {
        let heard = stage
            .say(&format!(
                "{hello}\r\nMAIL FROM:<>{mail}\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n"
            ))
            .await;
        let [message] = heard.delivered.as_slice() else {
            panic!("{heard:?}");
        };
        let expected = [
            format!("from {from} ([{PEER}])"),
            format!("by {MAIL_HOST} with {transport} id <id>;"),
            date.clone(),
        ];
        assert_eq!(message.received, expected);
        let envelope = &message.envelope;
        assert_eq!(envelope.peer, Peer::direct(PEER));
        assert_eq!(envelope.hello, from);
        assert_eq!(envelope.smtputf8, transport == "UTF8SMTP");
        assert_eq!(message.received_at_unix_ms, NOW_UNIX_MS);
    }
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_line_ends_the_session() {
    let scratch = Scratch::open("framing").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (line, code) in [
        ("NOOP\n", "500 5.5.2"),
        ("NO\rOP", "500 5.5.2"),
        ("NOOP\0", "500 5.5.2"),
        ("BDAT x", "501 5.5.4"),
        (&format!("BDAT {}", "1".repeat(2_000)), "501 5.5.4"),
        (&format!("NOOP {}\n", "a".repeat(2_000)), "500 5.5.2"),
    ] {
        let heard = stage.say(&format!("{line}\r\nNOOP\r\n")).await;
        assert_eq!(heard.codes(), ["220", code], "{line:?}");
        assert_eq!(heard.events, [Event::InvalidFraming]);
    }
    // Of a line that never ends, too.
    for line in ["NOOP\n", "NO\rO", "\0"] {
        let heard = stage.hear(&[line.as_bytes()], true).await;
        assert_eq!(heard.codes(), ["220", "500 5.5.2"], "{line:?}");
    }
}

#[tokio::test]
async fn a_delivery_that_fails_is_never_acknowledged() {
    let scratch = Scratch::open("delivery").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // Once in memory and once in a file.
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    let large = large_text();
    for text in ["a\r\n", &large] {
        let stream = format!("{READY}DATA\r\n{text}.\r\nNOOP\r\n");
        for (outcome, code, event) in [
            (Outcome::Temporary, "451 4.3.0", Event::MessageDeferred),
            (Outcome::Deferred, "451 4.7.1", Event::MessageDeferred),
            // The account was closed since `RCPT`.
            (Outcome::Refused, "550 5.2.1", Event::MessageRefused),
            (
                Outcome::Rejected(RefusalReason::ScoreTooHigh),
                "550 5.7.1",
                Event::MessageRefused,
            ),
        ] {
            stage.answer_with(move |_| outcome);
            let heard = stage.say(&stream).await;
            assert_eq!(after_ready(&heard), ["354", code, "250 2.0.0"]);
            assert_eq!(heard.events, [event]);
            scratch.assert_spool_is_empty();
        }

        stage.answer_with(|_| panic!("a fault of the delivery"));
        let heard = stage.say(&stream).await;
        assert_eq!(after_ready(&heard), ["354", "421 4.3.0"]);
        assert_eq!(heard.events, [Event::SessionPanicked]);
        scratch.assert_spool_is_empty();
        assert_eq!(scratch.store.spool().memory_in_use(), 0);

        // The next session is served.
        stage.answer_with(|_| Outcome::Stored);
        let heard = stage.say(&stream).await;
        assert_eq!(after_ready(&heard), ["354", STORED, "250 2.0.0"]);
        assert_eq!(text_of(&heard), text.as_bytes());
        scratch.assert_spool_is_empty();
    }
}

#[tokio::test]
async fn each_reason_of_the_spam_filter_has_a_reply_of_its_own() {
    let scratch = Scratch::open("rejected").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let mut told = BTreeSet::new();
    for reason in RefusalReason::all() {
        stage.answer_with(move |_| Outcome::Rejected(reason));
        let heard = stage.say(&format!("{READY}DATA\r\n.\r\n")).await;
        assert_eq!(after_ready(&heard), ["354", "550 5.7.1"], "{reason:?}");
        told.insert(heard.lines.last().expect("a reply").clone());
        scratch.assert_spool_is_empty();
    }
    assert_eq!(told.len(), RefusalReason::all().count());
}

/// Whoever sent a file that is not taken learns which, and why.
#[tokio::test]
async fn the_reply_tells_the_file_that_is_not_taken() {
    let scratch = Scratch::open("rejected-file").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for &class in FileClass::ALL {
        for (extension, is_in_archive, told) in [
            (
                Some("appinstaller"),
                true,
                " (.appinstaller), in an archive",
            ),
            (None, false, ", attached"),
        ] {
            let file = DangerousFile {
                class,
                extension,
                is_in_archive,
            };
            stage.answer_with(move |_| Outcome::RejectedForFile(file));
            let heard = stage.say(&format!("{READY}DATA\r\n.\r\n")).await;
            assert_eq!(after_ready(&heard), ["354", "550 5.7.1"], "{class:?}");
            let reply = heard.lines.last().expect("a reply");
            let words = class.words();
            let text = format!("An attachment is of a kind not taken here: {words}{told}");
            assert!(reply.contains(&text) && reply.len() < 512, "{reply}");
        }
    }
}

/// A message to `postmaster` or `abuse` is never refused for what it holds, so
/// it cannot have the recipients of one that may be.
#[tokio::test]
async fn a_recipient_who_is_never_refused_mail_has_a_message_of_its_own() {
    let scratch = Scratch::open("reserved").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let reserved = ["postmaster@example.org", "abuse@example.org"];
    for name in ["postmaster", "abuse"] {
        let Resolution::Found(mut found) = found(&[1], AccountState::Active, None) else {
            unreachable!("it is found")
        };
        found.step = Step::Reserved;
        let found = Resolution::Found(found);
        stage.site.set(name, Some("example.org"), found);
    }
    let others = ["user01@example.org", "team@example.org"];
    for (taken, deferred, refusals) in [
        (reserved, others, Refusals::Withheld),
        (others, reserved, Refusals::Made),
    ] {
        let named: String = [taken[0], deferred[0], taken[1], deferred[1]]
            .map(|to| format!("RCPT TO:<{to}>\r\n"))
            .concat();
        // One that is not taken decides nothing.
        let unknown = "RCPT TO:<nobody@example.org>\r\nRCPT TO:<closed@example.org>\r\n";
        let message = "DATA\r\n.\r\n";
        let heard = stage
            .say(&format!(
                "EHLO a\r\nMAIL FROM:<>\r\n{unknown}{named}{message}"
            ))
            .await;
        let codes = heard.codes();
        let to_recipients = &codes[codes.len() - 6..codes.len() - 2];
        let expected = ["250 2.1.5", "452 4.5.3", "250 2.1.5", "452 4.5.3"];
        assert_eq!(to_recipients, expected, "{codes:?}");
        assert_eq!(codes.last().map(|code| &**code), Some(STORED));
        let envelope = &heard.delivered[0].envelope;
        let recipients = envelope.recipients.iter().map(|to| &*to.address);
        assert_eq!(recipients.collect::<Vec<_>>(), taken);
        assert_eq!(envelope.refusals, refusals);
    }
}

#[tokio::test]
async fn a_peer_that_leaves_in_the_middle_leaves_nothing() {
    let scratch = Scratch::open("leaves").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    let large = large_text();
    for text in ["a\r\n", &large] {
        for sent in [
            format!("DATA\r\n{text}"),
            format!("DATA\r\n{text}."),
            format!("BDAT {}\r\n{text}", text.len()),
            format!("BDAT {} LAST\r\n{text}", text.len() + 1),
        ] {
            let heard = stage.say(&format!("{READY}{sent}")).await;
            assert!(heard.delivered.is_empty());
            assert_eq!(heard.events, []);
            scratch.assert_spool_is_empty();
            assert_eq!(scratch.store.spool().memory_in_use(), 0);
        }
    }
}

#[tokio::test]
async fn a_spool_file_that_changed_is_a_temporary_refusal() {
    let scratch = Arc::new(Scratch::open("altered").await);
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    let text = large_text();
    let spool = scratch.clone();
    stage.answer_with(move |_| {
        let [file] = &spool.spool_files()[..] else {
            panic!("one file");
        };
        let mut bytes = std::fs::read(file).expect("read");
        *bytes.last_mut().expect("a byte") ^= 1;
        std::fs::write(file, bytes).expect("written");
        Outcome::Stored
    });
    let heard = stage.say(&format!("{READY}DATA\r\n{text}.\r\n")).await;
    assert_eq!(after_ready(&heard), ["354", "451 4.3.0"]);
    assert!(heard.delivered.is_empty());
}

/// A store on the size-capped file system `scripts/check.sh` mounts, and a
/// file that takes all the rest of it.
async fn full_disk(name: &str) -> Option<(Scratch, std::fs::File, PathBuf)> {
    let Some(small_fs) = std::env::var_os("TABELLARIUS_SMALL_FS") else {
        let required = std::env::var_os("TABELLARIUS_REQUIRE_SMALL_FS").is_some()
            || std::env::var_os("CI").is_some();
        assert!(
            !required,
            "scripts/check.sh mounts a size-capped file system"
        );
        eprintln!("skipped: scripts/check.sh runs this test");
        return None;
    };
    let scratch = Scratch::open_in(PathBuf::from(small_fs), name).await;
    let filler = scratch.root().join("filler");
    let mut file = std::fs::File::create(&filler).expect("a filler");
    for block in [vec![0; 1 << 16], vec![0]] {
        while file.write_all(&block).is_ok() {}
    }
    Some((scratch, file, filler))
}

/// One test: two of them would take each other's room.
#[tokio::test]
async fn a_full_disk_refuses_the_message_for_now_and_the_session_goes_on() {
    let Some((scratch, file, filler)) = full_disk("full-disk").await else {
        return;
    };
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    full_disk_in_the_middle_of_chunks(&stage).await;
    full_disk_at_the_last_chunk(&stage, &file).await;
    drop(file);
    let large = "0123456789abcd\r\n".repeat(2 * SPOOL_MEMORY_PER_MESSAGE_BYTES / 16);
    let message =
        |text: &str| format!("MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n{text}.\r\n");
    // Refused for good, or its sender would try again for nothing.
    let too_large = large.repeat(3);
    let stream = format!(
        "EHLO a\r\n{}{}{}QUIT\r\n",
        message(&large),
        message(&too_large),
        message("a\r\n")
    );
    let heard = stage.say(&stream).await;
    let expected = [
        "220",
        "250",
        "250 2.1.0",
        "250 2.1.5",
        "354",
        "452 4.3.1", //
        "250 2.1.0",
        "250 2.1.5",
        "354",
        "552 5.3.4", //
        "250 2.1.0",
        "250 2.1.5",
        "354",
        STORED,
        "221 2.0.0",
    ];
    assert_eq!(heard.codes(), expected);
    assert_eq!(
        heard.events,
        [
            Event::MessageDeferred,
            Event::MessageRefused,
            Event::MessageStored
        ]
    );
    std::fs::remove_file(filler).expect("space back");
    let heard = stage.say(&stream).await;
    assert_eq!(heard.delivered.len(), 2);
}

/// A peer that does not wait for the replies to its chunks: each of them
/// tells it to come back, or it gives a good message up.
async fn full_disk_in_the_middle_of_chunks(stage: &Stage) {
    const CHUNK: usize = 1 << 12;
    let taken = SPOOL_MEMORY_PER_MESSAGE_BYTES / CHUNK;
    let refused = SMTP_IDLE_COMMANDS_MAX + 20;
    let line = "0123456789abcd\r\n".repeat(CHUNK / 16);
    let chunks = format!("BDAT {CHUNK}\r\n{line}").repeat(taken + refused - 1);
    let heard = stage
        .say(&format!(
            "{READY}{chunks}BDAT {CHUNK} LAST\r\n{line}\
             MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nBDAT 3 LAST\r\na\r\n"
        ))
        .await;
    let mut expected = vec!["250 2.0.0"; taken];
    expected.extend(vec!["452 4.3.1"; refused]);
    expected.extend(["250 2.1.0", "250 2.1.5", STORED]);
    assert_eq!(after_ready(&heard), expected);
    assert_eq!(text_of(&heard), b"a\r\n");
    assert_eq!(heard.events, [Event::MessageDeferred, Event::MessageStored]);
}

/// The text goes to the disk a chunk late: the last one once the message
/// ended.
async fn full_disk_at_the_last_chunk(stage: &Stage, filler: &std::fs::File) {
    const PAGE: usize = 1 << 12;
    let sealed = SPOOL_MEMORY_PER_MESSAGE_BYTES / CHUNK_LEN * (CHUNK_LEN + TAG_LEN);
    let room = sealed.next_multiple_of(PAGE);
    let full = filler.metadata().expect("a filler").len();
    filler.set_len(full - room as u64).expect("some room");
    let text = "0123456789abcd\r\n".repeat((SPOOL_MEMORY_PER_MESSAGE_BYTES + CHUNK_LEN) / 16);
    let heard = stage
        .say(&format!(
            "{READY}BDAT {}\r\n{text}BDAT 0 LAST\r\nNOOP\r\n",
            text.len()
        ))
        .await;
    let expected = ["250 2.0.0", "452 4.3.1", "250 2.0.0"];
    assert_eq!(after_ready(&heard), expected);
    assert_eq!(heard.events, [Event::MessageDeferred]);
    let mut filler = filler;
    while filler.write_all(&[0; PAGE]).is_ok() {}
}

/// Any other fault of the spool: here its directory is gone.
#[tokio::test]
async fn a_spool_that_fails_refuses_the_message_for_now_and_says_why() {
    let scratch = Scratch::open("no-spool").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    std::fs::remove_dir(scratch.root().join("data/spool")).expect("removed");
    let (lines, _guards) = Lines::capture();
    let heard = stage
        .say(&format!(
            "{READY}DATA\r\n{}.\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n\
             DATA\r\na\r\n.\r\n",
            large_text()
        ))
        .await;
    let expected = ["354", "451 4.3.0", "250 2.1.0", "250 2.1.5", "354", STORED];
    assert_eq!(after_ready(&heard), expected);
    assert_eq!(text_of(&heard), b"a\r\n");
    assert_eq!(heard.events, [Event::MessageDeferred, Event::MessageStored]);

    let logged = lines.take();
    let [fault, refusal, _stored] = logged.lines().collect::<Vec<_>>()[..] else {
        panic!("{logged}");
    };
    assert!(fault.contains("could not be kept"), "{fault}");
    assert!(refusal.contains("message refused"), "{refusal}");
    let id = |line: &str| {
        let (_, id) = line.split_once("id=").expect("an id");
        id.split(' ').next().expect("a word").to_owned()
    };
    assert_eq!(id(fault), id(refusal));
}

/// Whoever hears of a message knows that nothing is left of it here, even
/// when the delivery keeps the text.
#[tokio::test]
async fn the_file_of_a_message_is_gone_before_its_reply() {
    let scratch = Scratch::open("before-reply").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    let kept = Arc::new(Mutex::new(Vec::new()));
    for (outcome, code) in [
        (Outcome::Stored, STORED),
        (Outcome::Refused, "550 5.2.1"),
        (Outcome::Temporary, "451 4.3.0"),
    ] {
        let keep = kept.clone();
        let store = scratch.root().join("data/spool");
        stage.answer_with(move |message| {
            let files = std::fs::read_dir(&store).expect("the spool").count();
            assert_eq!(files, 1, "the message is in no file");
            keep.lock().unwrap().push(message.text.clone());
            outcome
        });
        let (mut peer, stream) = tokio::io::duplex(1 << 20);
        let talk = async {
            let message = format!("{READY}DATA\r\n{}.\r\n", large_text());
            peer.write_all(message.as_bytes()).await.expect("sent");
            read_until(&mut peer, code).await;
            assert_eq!(scratch.spool_files(), Vec::<PathBuf>::new(), "{code}");
            drop(peer);
        };
        tokio::join!(stage.serve(stream, PEER), talk);
    }
    for text in &*kept.lock().unwrap() {
        let mut read = String::new();
        std::io::Read::read_to_string(&mut text.reader(), &mut read).expect("still read");
        assert_eq!(read, large_text());
    }
    assert!(scratch.store.spool().disk_in_use() > large_text().len());
    kept.lock().unwrap().clear();
    scratch.assert_spool_is_empty();
}

#[tokio::test]
async fn replies_are_written_together_where_the_peer_does_not_wait() {
    let scratch = Scratch::open("pipelining").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let stream = "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nRSET\r\n\
                  MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\nNOOP\r\nQUIT\r\n";
    let script = Script::new(&[stream.as_bytes()], false);
    let writes = script.writes.clone();
    stage.serve(script, PEER).await;
    let writes = writes.lock().unwrap();
    let ends: Vec<_> = writes
        .iter()
        .map(|write| {
            let text = String::from_utf8_lossy(write);
            let last = text.trim_end().rsplit("\r\n").next().expect("a line");
            last[..3].to_owned()
        })
        .collect();
    // The greeting, EHLO, up to DATA, the message, NOOP, QUIT.
    assert_eq!(ends, ["220", "250", "354", "250", "250", "221"]);
}

/// A peer that says nothing more after `reads`, and the time it is given.
async fn time_given(stage: &Stage, reads: &[&[u8]]) -> (Heard, Duration) {
    timed(stage, stage.hear(reads, true)).await
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_says_nothing_loses_its_session() {
    let scratch = Scratch::open("silence").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let slack = Duration::from_secs(5);
    let refused = format!("{READY}{}", refused_message().trim_end_matches(".\r\n"));
    let unwanted = "BDAT 10\r\nabc".to_owned();
    let in_data = format!("{READY}DATA\r\nab");
    let in_chunk = format!("{READY}BDAT 10\r\nab");
    for (sent, code, limit) in [
        ("", "421 4.4.2", SMTP_COMMAND_TIMEOUT),
        ("NOOP\r\nNO", "421 4.4.2", SMTP_COMMAND_TIMEOUT),
        (&in_data, "421 4.4.2", SMTP_DATA_READ_TIMEOUT),
        (&in_chunk, "421 4.4.2", SMTP_DATA_READ_TIMEOUT),
        (&unwanted, "421 4.4.2", SMTP_DATA_READ_TIMEOUT),
        // It would send the message again for nothing.
        (&refused, "554 5.6.0", SMTP_DATA_READ_TIMEOUT),
    ] {
        let reads: Vec<&[u8]> = if sent.is_empty() {
            vec![]
        } else {
            vec![sent.as_bytes()]
        };
        let (heard, given) = time_given(&stage, &reads).await;
        assert_eq!(heard.codes().last().expect("a reply"), code, "{sent:?}");
        assert!(
            given >= limit - slack && given <= limit + slack,
            "{sent:?}: {given:?}"
        );
        assert!(heard.delivered.is_empty());
        let mut events = vec![Event::TimedOut];
        if code.starts_with('5') {
            events.insert(0, Event::MessageRefused);
        }
        assert_eq!(heard.events, events, "{sent:?}");
    }
}

/// Has a session in which the peer sends `start`, then `drop` for ever, once
/// each `interval`; gives the time it had, and the last code.
async fn drip(stage: &Stage, start: &str, drop: &str, interval: Duration) -> (Duration, String) {
    let (mut peer, stream) = tokio::io::duplex(1 << 16);
    let heard = Mutex::new(Duration::ZERO);
    let talk = async {
        peer.write_all(start.as_bytes()).await.expect("sent");
        while peer.write_all(drop.as_bytes()).await.is_ok() {
            tokio::time::sleep(interval).await;
            let mut heard = heard.lock().unwrap();
            *heard += interval;
            assert!(
                *heard < 2 * SMTP_SESSION_TIMEOUT,
                "{start}{drop}: not closed"
            );
        }
        let mut replies = String::new();
        let _ = peer.read_to_string(&mut replies).await;
        let last = replies.lines().last().expect("a reply").to_owned();
        last[..9].to_owned()
    };
    let ((), last) = tokio::join!(stage.serve(stream, PEER), talk);
    (heard.into_inner().unwrap(), last)
}

#[tokio::test(start_paused = true)]
async fn a_byte_now_and_then_does_not_keep_a_session() {
    let scratch = Scratch::open("drip").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    let often = Duration::from_secs(20);
    let rarely = SMTP_COMMAND_TIMEOUT - Duration::from_secs(60);
    let to_recipients = "EHLO a\r\nMAIL FROM:<>\r\n".to_owned();
    for (start, drop, interval, limit) in [
        (String::new(), "N", often, SMTP_COMMAND_TIMEOUT),
        // Each command in time.
        (String::new(), "NOOP\r\n", rarely, SMTP_SESSION_TIMEOUT),
        (
            to_recipients,
            "RCPT TO:<user01@example.org>\r\n",
            rarely,
            SMTP_SESSION_TIMEOUT,
        ),
        (format!("{READY}DATA\r\n"), "a", often, SMTP_SESSION_TIMEOUT),
        (
            format!("{READY}BDAT 1000\r\n"),
            "a",
            often,
            SMTP_SESSION_TIMEOUT,
        ),
        (READY.to_owned(), "BDAT 1\r\na", often, SMTP_SESSION_TIMEOUT),
        // After a message that was refused.
        (
            format!("{READY}{}", refused_chunk()),
            "BDAT 1\r\na",
            often,
            SMTP_SESSION_TIMEOUT,
        ),
        ("BDAT 1000\r\n".to_owned(), "a", often, SMTP_SESSION_TIMEOUT),
    ] {
        let (given, last) = drip(&stage, &start, drop, interval).await;
        assert_eq!(last, "421 4.4.2", "{start}{drop}");
        let slack = 2 * interval;
        assert!(
            given >= limit - slack && given <= limit + slack,
            "{start}{drop}: {given:?}"
        );
    }
}

/// The time of a session starts again with each message stored, and with
/// nothing else.
#[tokio::test(start_paused = true)]
async fn a_session_goes_on_as_long_as_it_brings_messages() {
    const MESSAGE: &str = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\na\r\n.\r\n";
    let refused = format!(
        "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n{}",
        refused_message()
    );
    let scratch = Scratch::open("long-session").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let pause = SMTP_COMMAND_TIMEOUT - Duration::from_secs(60);
    // The commands that come in time, in all but the last part of the limit.
    let pauses = (SMTP_SESSION_TIMEOUT.as_secs() / pause.as_secs()) as u32 - 1;
    let (mut peer, stream) = tokio::io::duplex(1 << 16);
    let talk = async {
        peer.write_all(b"EHLO a\r\n").await.expect("sent");
        for (message, code) in [
            (MESSAGE, STORED),
            (MESSAGE, STORED),
            (&refused, "554 5.6.0"),
        ] {
            for _ in 0..pauses {
                tokio::time::sleep(pause).await;
                peer.write_all(b"NOOP\r\n").await.expect("sent");
            }
            peer.write_all(message.as_bytes()).await.expect("sent");
            read_until(&mut peer, code).await;
        }
        codes_to_the_end(&mut peer).await
    };
    let (((), codes), given) = timed(&stage, async {
        tokio::join!(stage.serve(stream, PEER), talk)
    })
    .await;
    assert_eq!(codes, ["421 4.4.2"]);
    assert_eq!(stage.delivery.delivered.lock().unwrap().len(), 2);
    let expected = 2 * pauses * pause + SMTP_SESSION_TIMEOUT;
    let slack = Duration::from_secs(5);
    assert!(
        given >= expected - slack && given <= expected + slack,
        "{given:?}"
    );
}

/// A peer whose bytes are there whenever the server reads: `start`, then
/// `rest` again and again.
struct Flood {
    start: Vec<u8>,
    rest: Vec<u8>,
    at: usize,
    written: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Flood {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // As a socket does: the task has to give its thread back at times.
        let turn = ready!(tokio::task::coop::poll_proceed(context));
        // A few bytes, so that the test does not take long.
        for _ in 0..buffer.remaining().min(64) {
            let at = self.at;
            let byte = match at.checked_sub(self.start.len()) {
                None => self.start[at],
                Some(at) => self.rest[at % self.rest.len()],
            };
            buffer.put_slice(&[byte]);
            self.at += 1;
        }
        turn.made_progress();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Flood {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.written.lock().unwrap().extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The time never moves on by itself here, since the session always has
/// something to do.
#[test]
fn a_peer_whose_bytes_never_stop_escapes_no_limit() {
    // A runtime that always has something to do looks at its timers now and
    // then: here at each turn, so that they are not many steps late.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .event_interval(1)
        .build();
    runtime.expect("a runtime").block_on(flood_each_limit());
}

async fn flood_each_limit() {
    let scratch = Scratch::open("flood").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = SMTP_MESSAGE_SIZE_MAX_BYTES;
    let step = SMTP_COMMAND_TIMEOUT / 5;
    let stopped_at = 3 * step;
    let refused = format!("{READY}DATA\r\n{}", "x".repeat(SMTP_TEXT_LINE_MAX_BYTES));
    for (start, rest, stops, code, limit) in [
        ("", "N", false, "421 4.4.2", SMTP_COMMAND_TIMEOUT),
        (
            READY,
            "BDAT 1\r\na",
            false,
            "421 4.4.2",
            SMTP_SESSION_TIMEOUT,
        ),
        // Refused at its start, so that none of it is kept, and no reply is
        // due before its end.
        (&refused, "a\r\n", false, "554 5.6.0", SMTP_SESSION_TIMEOUT),
        ("", "N", true, "421 4.3.2", stopped_at),
    ] {
        let written = Arc::new(Mutex::new(Vec::new()));
        let peer = Flood {
            start: start.as_bytes().to_vec(),
            rest: rest.as_bytes().to_vec(),
            at: 0,
            written: written.clone(),
        };
        let mut given = Duration::ZERO;
        let time = async {
            // Some steps more: the peer is read for a while after the reply.
            while given < limit + 10 * step {
                tokio::time::advance(step).await;
                given += step;
                if stops && given == stopped_at {
                    stage.goodbye.cancel();
                }
            }
        };
        tokio::select! {
            () = stage.serve(peer, PEER) => {}
            () = time => panic!("{start}{rest}: not closed"),
        }
        let written = String::from_utf8(written.lock().unwrap().clone()).expect("text");
        assert_eq!(code_of(written.lines().last().expect("a reply")), code);
        assert!(given >= limit, "{start}{rest}: {given:?}");
    }
}

/// Every reply is read in time, and the chunks are there before.
#[tokio::test(start_paused = true)]
async fn a_peer_that_reads_slowly_has_no_more_time() {
    let scratch = Scratch::open("slow-reader").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    let (peer, stream) = tokio::io::duplex(1 << 8);
    let (mut heard, mut said) = tokio::io::split(peer);
    let talk = async {
        said.write_all(READY.as_bytes()).await.expect("sent");
        while said.write_all(b"BDAT 1\r\na").await.is_ok() {}
    };
    let listen = async {
        let mut part = [0; 1 << 6];
        while matches!(heard.read(&mut part).await, Ok(1..)) {
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    };
    let served = async {
        tokio::select! {
            () = stage.serve(stream, PEER) => {}
            _ = async { tokio::join!(talk, listen) } => panic!("the peer goes on"),
        }
    };
    let limit = SMTP_SESSION_TIMEOUT;
    let session = tokio::time::timeout(2 * limit, served);
    let (ended, given) = timed(&stage, session).await;
    ended.expect("closed");
    let slack = 2 * SMTP_LINGER + Duration::from_secs(5);
    assert!(given >= limit && given <= limit + slack, "{given:?}");
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_read_loses_its_session() {
    let scratch = Scratch::open("unread").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // Less than the greeting.
    let (_peer, stream) = tokio::io::duplex(4);
    // It returns, whatever the peer does.
    let served = tokio::time::timeout(2 * SMTP_COMMAND_TIMEOUT, stage.serve(stream, PEER));
    served.await.expect("closed");
    let events = |stage: &Stage| std::mem::take(&mut *stage.site.events.lock().unwrap());
    assert_eq!(events(&stage), [Event::TimedOut]);

    // One whose connection fails did not take its time.
    let (peer, stream) = tokio::io::duplex(4);
    let leave = async {
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), leave);
    assert_eq!(events(&stage), []);

    // A server that stops does not wait for it, whenever it was told to.
    for told in [Duration::from_secs(30), Duration::ZERO] {
        let stage = Stage::new(scratch.store.spool().clone());
        let (_peer, stream) = tokio::io::duplex(4);
        let stop = async {
            tokio::time::sleep(told).await;
            stage.goodbye.cancel();
        };
        let session = async { tokio::join!(stage.serve(stream, PEER), stop) };
        let (_, given) = timed(&stage, session).await;
        let slack = Duration::from_secs(2);
        assert!(given <= told + SMTP_LINGER + slack, "{told:?}: {given:?}");
        assert_eq!(events(&stage), []);
    }
}

/// A socket closed with bytes unread may drop the last reply.
#[tokio::test(start_paused = true)]
async fn what_the_peer_still_sends_is_read_for_a_while_after_the_last_reply() {
    let scratch = Scratch::open("linger").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let (mut peer, stream) = tokio::io::duplex(1 << 10);
    let talk = async {
        peer.write_all(b"NO\nOP\r\n").await.expect("sent");
        let mut replies = String::new();
        peer.read_to_string(&mut replies).await.expect("read");
        let last = replies.lines().last().expect("a reply");
        assert!(last.starts_with("500 "), "{last}");
        let more = peer.write_all(&[b'a'; 1 << 16]).await;
        more.expect("read by the server");
        // It never closes.
        peer
    };
    let served = tokio::time::timeout(2 * SMTP_LINGER, stage.serve(stream, PEER));
    let (served, _peer) = tokio::join!(served, talk);
    served.expect("closed");
}

/// A stop waits for the last session, and a peer that is gone never closes.
#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_close_holds_up_a_stop_for_a_moment_only() {
    let scratch = Scratch::open("drain-linger").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let (mut peer, stream) = tokio::io::duplex(1 << 10);
    let talk = async {
        read_until(&mut peer, "220 ").await;
        stage.goodbye.cancel();
        let told = tokio::time::sleep(Duration::ZERO).deadline();
        codes_to_the_end(&mut peer).await;
        told
    };
    let ((), told) = tokio::join!(stage.serve(stream, PEER), talk);
    assert_eq!(told.elapsed(), DRAIN_LINGER);
}

/// The message under way ends and is answered. The next one, which the peer
/// sent ahead, does not start.
#[tokio::test(start_paused = true)]
async fn a_server_that_stops_ends_a_message_first() {
    const NEXT: &str = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nBDAT 1 LAST\r\nc";
    let scratch = Scratch::open("drain").await;
    let refused = refused_chunk();
    for (begun, reply, end, text) in [
        ("DATA\r\na", "354 ", "b\r\n.\r\n", "ab\r\n"),
        ("BDAT 1\r\na", "Chunk", "BDAT 1 LAST\r\nb", "ab"),
        ("BDAT 1\r\naBDAT 2\r\nb", "Chunk", "cBDAT 0 LAST\r\n", "abc"),
        // A refusal is an end too.
        ("BDAT 1\r\na", "Chunk", &refused, ""),
    ] {
        let stage = Stage::new(scratch.store.spool().clone());
        let (mut peer, stream) = tokio::io::duplex(1 << 16);
        let talk = async {
            let start = format!("{READY}{begun}");
            peer.write_all(start.as_bytes()).await.expect("sent");
            read_until(&mut peer, reply).await;
            stage.goodbye.cancel();
            // The session is told while it waits.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let rest = format!("{end}{NEXT}");
            peer.write_all(rest.as_bytes()).await.expect("sent");
            codes_to_the_end(&mut peer).await
        };
        let ((), codes) = tokio::join!(stage.serve(stream, PEER), talk);
        let delivered = stage.delivery.delivered.lock().unwrap();
        let texts: Vec<_> = delivered.iter().map(|message| &*message.text).collect();
        let (code, expected) = if text.is_empty() {
            ("554 5.6.0", vec![])
        } else {
            (STORED, vec![text.as_bytes()])
        };
        assert_eq!(texts, expected, "{begun}");
        assert_eq!(codes.last().expect("a reply"), "421 4.3.2", "{begun}");
        assert_eq!(codes[codes.len() - 2], code, "{begun}");
        let taken = codes[..codes.len() - 2].iter();
        assert!(taken.clone().all(|code| code == "250 2.0.0"), "{codes:?}");
        assert_eq!(taken.count(), usize::from(text == "abc"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_stops_waits_for_nothing_but_a_message() {
    let scratch = Scratch::open("drain-idle").await;
    let refused = format!("{READY}{}BDAT 1000\r\nabc", refused_chunk());
    for (begun, last) in [
        ("", "220 "),
        ("NO", "220 "),
        // Until the end of the chunk there is nothing to do but read it.
        ("BDAT 1000\r\nabc", "220 "),
        (&refused, "554 5.6.0"),
        (READY, "250 2.1.5"),
    ] {
        let stage = Stage::new(scratch.store.spool().clone());
        let (mut peer, stream) = tokio::io::duplex(1 << 16);
        let told = Duration::from_secs(5);
        let talk = async {
            peer.write_all(begun.as_bytes()).await.expect("sent");
            read_until(&mut peer, last).await;
            tokio::time::sleep(told).await;
            stage.goodbye.cancel();
            let codes = codes_to_the_end(&mut peer).await;
            drop(peer);
            codes
        };
        let session = async { tokio::join!(stage.serve(stream, PEER), talk) };
        let (((), codes), given) = timed(&stage, session).await;
        assert_eq!(codes, ["421 4.3.2"], "{begun}");
        assert!(given <= told + Duration::from_secs(5), "{begun}: {given:?}");
    }
}

/// Past the deadline of a stop the server waits for no peer. One in the
/// middle of a message is told so all the same.
#[tokio::test(start_paused = true)]
async fn a_session_that_is_cut_tells_its_peer_and_waits_for_nothing() {
    let scratch = Scratch::open("cut").await;
    let refused = format!("{READY}{}BDAT 1\r\n", refused_chunk());
    for (begun, reply, last) in [
        (&*format!("{READY}DATA\r\na"), "354 ", "421 4.3.2"),
        (&format!("{READY}BDAT 9\r\na"), "250 2.1.5", "421 4.3.2"),
        (&format!("{READY}BDAT 1\r\na"), "Chunk", "421 4.3.2"),
        // `421` would have it send the message again.
        (
            &format!("{READY}DATA\r\n{}", "a\r\n".repeat(MAX_SIZE)),
            "354 ",
            "552 5.3.4",
        ),
        // Nothing is received any more: it was told at once.
        (&refused, "554 5.6.0", "421 4.3.2"),
    ] {
        let stage = Stage::new(scratch.store.spool().clone());
        let (mut peer, stream) = tokio::io::duplex(1 << 16);
        // The time of the tests moves by the second.
        let patience = Duration::from_millis(20_500);
        let talk = async {
            peer.write_all(begun.as_bytes()).await.expect("sent");
            read_until(&mut peer, reply).await;
            stage.goodbye.cancel();
            tokio::time::sleep(patience).await;
            stage.cut.cancel();
            // It never closes, and its side is still open.
            (codes_to_the_end(&mut peer).await, peer)
        };
        let session = async { tokio::join!(stage.serve(stream, PEER), talk) };
        let (((), (codes, _peer)), given) = timed(&stage, session).await;
        assert_eq!(codes.last().expect("a reply"), last, "{begun:.60}");
        assert_eq!(given.as_secs(), patience.as_secs(), "{begun:.60}");
        assert_eq!(stage.delivery.delivered.lock().unwrap().len(), 0);
        scratch.assert_spool_is_empty();
    }

    // One that does not read is not waited for either.
    let stage = Stage::new(scratch.store.spool().clone());
    let (_peer, stream) = tokio::io::duplex(4);
    let stop = async {
        stage.goodbye.cancel();
        tokio::time::sleep(SMTP_LINGER / 4).await;
        stage.cut.cancel();
    };
    let session = async { tokio::join!(stage.serve(stream, PEER), stop) };
    let (_, given) = timed(&stage, session).await;
    assert_eq!(given, Duration::ZERO, "less than a second");
}

/// The caller sees to it that the deliveries end, and what they say is true.
#[tokio::test(start_paused = true)]
async fn a_session_that_is_cut_gives_the_answer_of_its_delivery() {
    let scratch = Scratch::open("cut-delivery").await;
    for (outcome, code) in [(Outcome::Stored, STORED), (Outcome::Temporary, "451 4.3.0")] {
        let stage = Stage::new(scratch.store.spool().clone());
        let gate = CancellationToken::new();
        *stage.delivery.gate.lock().unwrap() = Some(gate.clone());
        stage.answer_with(move |_| outcome);
        let (mut peer, stream) = tokio::io::duplex(1 << 16);
        let talk = async {
            let sent = format!("{READY}DATA\r\na\r\n.\r\n");
            peer.write_all(sent.as_bytes()).await.expect("sent");
            read_until(&mut peer, "354 ").await;
            while stage.delivery.waiting.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
            stage.goodbye.cancel();
            stage.cut.cancel();
            tokio::time::sleep(Duration::from_secs(1)).await;
            gate.cancel();
            codes_to_the_end(&mut peer).await
        };
        let ((), codes) = tokio::join!(stage.serve(stream, PEER), talk);
        assert_eq!(codes, [code, "421 4.3.2"]);
    }
}

/// Nothing a session calls may take the server with it, whenever it fails.
#[tokio::test]
async fn a_site_that_panics_at_each_call_ends_its_session_alone() {
    let scratch = Scratch::open("broken").await;
    // From the first word on.
    let stage = Stage::new(scratch.store.spool().clone());
    stage.site.is_broken.store(true, Ordering::Relaxed);
    let (lines, _guards) = Lines::capture();
    assert_eq!(stage.say("NOOP\r\n").await.codes(), ["421 4.3.0"]);
    let logged = lines.take();
    assert_eq!(logged.lines().count(), 1, "{logged}");
    assert!(logged.contains("failed and is closed"), "{logged}");

    // Once a recipient was taken: at the end of the message, when it is given
    // up, and when the peer leaves in the middle of it.
    for (sent, codes) in [
        ("DATA\r\na\r\n.\r\n", vec!["354", "421 4.3.0"]),
        ("BDAT 1\r\naRSET\r\n", vec!["250 2.0.0", "421 4.3.0"]),
        ("BDAT 1\r\na", vec!["250 2.0.0"]),
    ] {
        let stage = Stage::new(scratch.store.spool().clone());
        let site = stage.site.clone();
        // The first one has the sender checked, which asks the site as well.
        let is_second = AtomicBool::new(false);
        stage.resolve_with(move |_, _| {
            let breaks = is_second.swap(true, Ordering::Relaxed);
            site.is_broken.store(breaks, Ordering::Relaxed);
            found(&[1], AccountState::Active, None)
        });
        let second = "RCPT TO:<user02@example.org>\r\n";
        let heard = stage.say(&format!("{READY}{second}{sent}")).await;
        let codes = [vec!["250 2.1.5"], codes].concat();
        assert_eq!(after_ready(&heard), codes, "{sent}");
        assert_eq!(scratch.store.spool().memory_in_use(), 0);
    }
}

/// Where the logs go may fail as well.
#[tokio::test]
async fn a_session_that_fails_is_counted_even_if_it_cannot_be_logged() {
    let scratch = Scratch::open("no-logs").await;
    let stage = Stage::new(scratch.store.spool().clone());
    stage.resolve_with(|_, _| panic!("a fault of the directory"));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(|| -> Lines { panic!("no logs") })
        .finish();
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let _guard = tracing::subscriber::set_default(subscriber);
    let heard = stage.say(READY).await;
    assert_eq!(heard.codes().last().expect("a reply"), "421 4.3.0");
    assert_eq!(heard.events, [Event::SessionPanicked]);
}

/// The server may stop waiting for a session at any point.
#[tokio::test]
async fn a_session_that_is_dropped_leaves_no_message_and_says_what_it_knows() {
    let scratch = Scratch::open("dropped").await;
    let (lines, _guards) = Lines::capture();
    for text in ["a\r\n".to_owned(), large_text()] {
        for is_whole in [false, true] {
            let stage = Stage::new(scratch.store.spool().clone());
            *stage.site.max_message_size.lock().unwrap() = 1 << 20;
            // The delivery starts, and never ends.
            *stage.delivery.gate.lock().unwrap() = Some(Default::default());
            let end = if is_whole { ".\r\n" } else { "" };
            let sent = format!("{READY}DATA\r\n{text}{end}");
            let reads = [sent.as_bytes()];
            let session = stage.hear(&reads, true);
            let begun = async {
                let spool = scratch.store.spool();
                let held = || spool.memory_in_use() + spool.disk_in_use();
                while held() == 0 || is_whole && stage.delivery.waiting.load(Ordering::Relaxed) == 0
                {
                    tokio::task::yield_now().await;
                }
            };
            tokio::select! {
                _ = session => panic!("it has no end"),
                () = begun => {}
            }
            assert!(stage.delivery.delivered.lock().unwrap().is_empty());
            assert_eq!(*stage.site.events.lock().unwrap(), []);
            // A write that had begun on the blocking pool goes on to its end.
            let given_back = async {
                while scratch.store.spool().memory_in_use() > 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let given_back = tokio::time::timeout(Duration::from_secs(30), given_back);
            given_back.await.expect("the memory is given back");
            scratch.assert_spool_is_empty();
            let logged = lines.take();
            if is_whole {
                // The delivery alone may know what becomes of it.
                assert_eq!(logged, "");
                continue;
            }
            assert_eq!(logged.lines().count(), 1, "{logged}");
            assert!(logged.contains("given up"), "{logged}");
            assert!(logged.contains("id=") && logged.contains("pseudonym-of-peer"));
        }
    }
}

/// From the moment the delivery has it, whatever happens to the session.
#[tokio::test]
async fn a_message_stored_is_counted_even_if_the_session_is_dropped() {
    let scratch = Scratch::open("stored-dropped").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.site.max_message_size.lock().unwrap() = 1 << 20;
    let (lines, _guards) = Lines::capture();
    let sent = format!("{READY}DATA\r\n{}.\r\n", large_text());
    let reads = [sent.as_bytes()];
    tokio::select! {
        biased;
        _ = stage.hear(&reads, true) => panic!("it has no end"),
        // The file is not removed yet.
        () = async {
            while stage.delivery.delivered.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    assert_eq!(*stage.site.events.lock().unwrap(), [Event::MessageStored]);
    let logged = lines.take();
    assert_eq!(logged.lines().count(), 1, "{logged}");
    assert!(logged.contains("message stored"), "{logged}");
}

/// What the peer said is personal data, and `Debug` ends in the logs.
#[tokio::test]
async fn the_debug_form_of_a_message_shows_nothing_the_peer_said() {
    let scratch = Scratch::open("debug").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let marker = || "marker".to_owned();
    let mut stage_relay = stage.relays.peer(RELAY);
    stage_relay.speak_for(OriginalClient {
        address: Some(PEER),
        helo: Some(marker()),
    });
    stage.answer_with(move |message| {
        let original = OriginalRecipient {
            kind: marker(),
            address: marker(),
        };
        let recipient = Recipient {
            address: marker(),
            tag: Some(marker()),
            accounts: vec![account(1)],
            notify: None,
            original: Some(original.clone()),
        };
        let envelope = Envelope {
            peer: stage_relay.clone(),
            hello: marker(),
            sender: Some(marker()),
            smtputf8: true,
            returned: None,
            id: Some(marker()),
            recipients: vec![recipient.clone(); 3],
            refusals: Refusals::Made,
        };
        let full = Message {
            id: marker(),
            received_at_unix_ms: 0,
            received: [marker(), marker(), marker()],
            envelope: envelope.clone(),
            session: message.session.clone(),
            text: message.text.clone(),
        };
        let account = account(1).to_string();
        for shown in [
            format!("{original:?}"),
            format!("{recipient:?}"),
            format!("{envelope:?}"),
            format!("{full:?}"),
        ] {
            for secret in ["marker", &account, "192.0.2"] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
        assert!(format!("{full:?}").contains("recipients: 3"));
        assert!(format!("{full:?}").contains("size: 8"));
        Outcome::Stored
    });
    let heard = stage.say(&format!("{READY}DATA\r\nmarker\r\n.\r\n")).await;
    assert_eq!(after_ready(&heard), ["354", STORED]);
}

#[tokio::test]
async fn the_replies_do_not_depend_on_how_the_stream_is_cut() {
    let scratch = Scratch::open("cuts").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (name, stream) in DIALOGUES {
        let stream = stream.as_bytes();
        let by_byte: Vec<_> = stream.chunks(1).collect();
        for peer in [PEER, RELAY] {
            let heard = stage.assert_sound(peer, stream, &by_byte).await;
            assert!(heard.lines.len() > 1, "{name}");
            for at in 1..stream.len() {
                let (first, second) = stream.split_at(at);
                stage.assert_sound(peer, stream, &[first, second]).await;
            }
        }
    }
}

#[tokio::test]
async fn each_message_has_one_line_in_the_logs_which_names_nobody() {
    let scratch = Scratch::open("logs").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let (lines, _guards) = Lines::capture();
    let xclient = "XCLIENT ADDR=198.51.100.7 HELO=client.example.net\r\n";
    let xforward = "XFORWARD ADDR=198.51.100.8 HELO=client.example.net\r\n";
    let begin = |before: &str, after: &str| {
        format!(
            "EHLO client.example.net\r\n{before}EHLO relay.example.net\r\n{after}\
             MAIL FROM:<sender@example.net>\r\n\
             RCPT TO:<user01+secret@example.org>\r\nRCPT TO:<user01@example.org>\r\n"
        )
    };
    const STORED_FOR_SEVERAL: &str = "RCPT TO:<user02@example.org>\r\nDATA\r\nprivate\r\n.\r\n";
    // Who connected, whomever it speaks for.
    let sessions = [
        (PEER, "pseudonym-of-peer", begin(xclient, xforward)),
        (RELAY, "pseudonym-of-relay", begin("", "")),
        (RELAY, "pseudonym-of-relay", begin(xclient, "")),
        (RELAY, "pseudonym-of-relay", begin("", xforward)),
        (RELAY, "pseudonym-of-relay", begin(xclient, xforward)),
    ];
    let cases: [(&str, Option<Outcome>, &str); 7] = [
        (
            "DATA\r\nSubject: private\r\n.\r\n",
            Some(Outcome::Stored),
            "message stored",
        ),
        (STORED_FOR_SEVERAL, Some(Outcome::Stored), "message stored"),
        (
            "DATA\r\nSubject: private\r\n.\r\n",
            Some(Outcome::Refused),
            "message refused",
        ),
        ("DATA\r\nSubject: private\r\n.\r\n", None, "failed"),
        (
            "DATA\r\nSubject: private\n\r\n.\r\n",
            Some(Outcome::Stored),
            "message refused",
        ),
        (
            "DATA\r\nSubject: private\r\n",
            Some(Outcome::Stored),
            "given up",
        ),
        ("BDAT 1\r\nSRSET\r\n", Some(Outcome::Stored), "given up"),
    ];
    let cases = cases.iter();
    for ((sent, outcome, expected), (peer, pseudonym, begin)) in
        cases.flat_map(|case| sessions.iter().map(|session| (*case, session)))
    {
        let id = Arc::new(Mutex::new(None));
        let seen = id.clone();
        stage.answer_with(move |message| {
            *seen.lock().unwrap() = Some(message.id.clone());
            outcome.unwrap_or_else(|| panic!("a fault"))
        });
        let stream = format!("{begin}{sent}");
        let script = Script::new(&[stream.as_bytes()], false);
        stage.serve(script, *peer).await;
        let logged = lines.take();
        assert_eq!(logged.lines().count(), 1, "{logged}");
        assert!(logged.contains(expected), "{logged}");
        assert!(
            logged.contains("id=") && logged.contains(pseudonym),
            "{pseudonym}: {logged}"
        );
        if let Some(id) = id.lock().unwrap().as_deref() {
            assert!(logged.contains(id), "{logged}");
        }
        // Only a message that is stored says whom it was for, when that is
        // one account.
        let names_account = expected == "message stored" && sent != STORED_FOR_SEVERAL;
        assert_eq!(
            logged.contains("account-pseudonym"),
            names_account,
            "{logged}"
        );
        let account = account(1).to_string();
        for secret in [
            &account, "192.0.2", "198.51", "example", "user01", "sender", "Subject", "private",
        ] {
            assert!(!logged.contains(secret), "{logged}");
        }
    }
}
