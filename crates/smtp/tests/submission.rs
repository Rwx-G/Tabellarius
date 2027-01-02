//! Submission: who signs in, what they may send, and what leaves of it.

#![forbid(unsafe_code)]

mod client;
mod logs;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[path = "support/smuggling.rs"]
mod smuggling;
mod submitting;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use logs::Lines;
use scratch::Scratch;
use smuggling::{SMUGGLING, smuggled};
use submitting::{
    Desk, GONE, LOGIN, SECRET, SENDER, SENDER_OF_A_PATTERN, SOME_ID, SUBMISSIONS, UNSUBSCRIBED,
    identity, plain, sign_in,
};
use support::{MAIL_HOST, MAX_SIZE, NOW_UNIX_MS, PEER};
use tabellarius_queue::{NoPlaces, SendingPeriod};
use tabellarius_smtp::{SubmissionEvent, SubmissionRefusal, SubmissionStart, Submitted};
use tabellarius_types::limits::{
    OUTGOING_HEADER_MAX_BYTES, SMTP_DELIVERY_TIMEOUT, SMTP_EXCESS_BYTES_MAX, SMTP_GUESS_WAIT,
    SMTP_GUESSES_MAX, SMTP_IDLE_COMMANDS_MAX, SMTP_MESSAGE_SIZE_MAX_BYTES,
    SMTP_RECIPIENTS_REFUSED_MAX, SMTP_SESSION_TIMEOUT, SUBMISSION_SESSIONS_PER_IDENTITY_MAX,
    SUBMISSION_SIGN_IN_TIMEOUT, SUBMISSION_SIGN_INS_FAILED_MAX,
    SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX, SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX,
};
use tabellarius_types::utc::Rfc5322;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::Instant;

const READY: &str = "MAIL FROM:<shop@example.org>\r\nRCPT TO:<user01@example.org>\r\n";
const MESSAGE: &str = "From: Shop <shop@example.org>\r\nSubject: a\r\n\r\nb\r\n";
const STORED: &str = "250 2.0.0";

async fn desk(name: &str) -> (Scratch, Desk) {
    let scratch = Scratch::open(&format!("submission-{name}")).await;
    let desk = Desk::new(scratch.store.spool().clone());
    (scratch, desk)
}

/// `message` after `DATA`, for somebody who takes it.
fn data(message: &str) -> String {
    format!("{READY}DATA\r\n{message}.\r\n")
}

/// Says `said` in plaintext on port 587, then leaves.
async fn in_plaintext(desk: &Desk, said: &str) -> submitting::Heard {
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        peer.write_all(said.as_bytes()).await.expect("sent");
        peer.shutdown().await.expect("sent");
        let mut heard = Vec::new();
        peer.read_to_end(&mut heard).await.expect("read");
        heard
    };
    let ((), heard) = tokio::join!(desk.serve(stream, SubmissionStart::StartTls), talk);
    desk.gather(heard)
}

#[tokio::test]
async fn before_tls_a_client_can_only_start_it() {
    let (_scratch, desk) = desk("plaintext").await;
    let heard = in_plaintext(&desk, "EHLO a\r\n").await;
    assert_eq!(heard.lines[0], format!("220 {MAIL_HOST} ESMTP"));
    assert!(heard.lines[1].starts_with(&format!("250-{MAIL_HOST}")));
    assert_eq!(heard.lines[2..], ["250 STARTTLS"]);

    for (line, code) in [
        ("HELO a", "250"),
        ("NOOP", "250 2.0.0"),
        ("RSET", "250 2.2.0"),
        ("QUIT", "221 2.0.0"),
        ("AUTH PLAIN", "538 5.7.11"),
        (plain(LOGIN, SECRET).trim_end(), "538 5.7.11"),
        ("AUTH LOGIN ***", "538 5.7.11"),
        ("AUTH CRAM-MD5", "538 5.7.11"),
        ("MAIL FROM:<shop@example.org>", "530 5.7.0"),
        ("RCPT TO:<user01@example.org>", "530 5.7.0"),
        ("DATA", "530 5.7.0"),
        ("BDAT 0 LAST", "530 5.7.0"),
        ("VRFY user01", "530 5.7.0"),
        ("EXPN team", "502 5.5.1"),
        ("XCLIENT ADDR=192.0.2.9", "502 5.5.1"),
    ] {
        let heard = in_plaintext(&desk, &format!("EHLO a\r\n{line}\r\n")).await;
        assert_eq!(heard.codes()[2], code, "{line}");
        assert!(!heard.events.contains(&SubmissionEvent::SignedIn), "{line}");
    }
    // Without a certificate nobody can sign in, and nobody is asked to.
    desk.certificates.replace([]);
    let heard = in_plaintext(&desk, "EHLO a\r\nSTARTTLS\r\n").await;
    assert_eq!(heard.codes(), ["220", "250", "454 4.7.0"]);
    assert!(!heard.lines.iter().any(|line| line.ends_with("STARTTLS")));
}

/// A client is not to get used to a certificate that is over.
#[tokio::test]
async fn an_expired_certificate_serves_nobody() {
    let (_scratch, desk) = desk("expired").await;
    desk.clock.set(100_000_000_000_000);
    let heard = in_plaintext(&desk, "EHLO a\r\nSTARTTLS\r\n").await;
    assert_eq!(heard.codes(), ["220", "250", "454 4.7.0"]);
    let (peer, stream) = duplex(1 << 16);
    let (refused, ()) = tokio::join!(
        client::connect(&desk.certificate, peer),
        desk.serve(stream, SubmissionStart::Tls),
    );
    assert!(refused.is_err());
    assert_eq!(
        desk.gather(Vec::new()).events,
        [SubmissionEvent::HandshakeFailed]
    );
}

#[tokio::test]
async fn a_client_signs_in_after_starttls_as_it_does_with_tls_first() {
    let (_scratch, desk) = desk("starttls").await;
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        peer.write_all(b"EHLO a\r\nSTARTTLS\r\n")
            .await
            .expect("sent");
        let mut heard = String::new();
        let mut part = [0; 1 << 10];
        while !heard.contains("220 2.0.0 ") {
            let read = peer.read(&mut part).await.expect("read");
            assert!(read > 0, "closed: {heard}");
            heard += std::str::from_utf8(&part[..read]).expect("text");
        }
        let connected = client::connect(&desk.certificate, peer).await;
        let mut peer = connected.expect("the handshake is made");
        let said = format!("{}{}", sign_in(), data(MESSAGE));
        peer.write_all(said.as_bytes()).await.expect("sent");
        peer.shutdown().await.expect("sent");
        let mut heard = Vec::new();
        let _ = peer.read_to_end(&mut heard).await;
        heard
    };
    let ((), heard) = tokio::join!(desk.serve(stream, SubmissionStart::StartTls), talk);
    let heard = desk.gather(heard);
    // No second greeting.
    let expected = ["250", "235 2.7.0", "250 2.1.0", "250 2.1.5", "354", STORED];
    assert_eq!(heard.codes(), expected);
}

/// What `EHLO` offers over TLS: all that port 25 does but `DSN`.
#[tokio::test]
async fn what_is_offered_has_no_delivery_reports_and_auth_until_it_served() {
    let (scratch, desk) = desk("ehlo").await;
    let offered = |lines: &[String]| -> Vec<String> {
        let lines = lines.iter().filter(|line| line.starts_with("250"));
        lines.skip(1).map(|line| line[4..].to_owned()).collect()
    };
    let stage = support::Stage::new(scratch.store.spool().clone());
    let mut of_port_25 = offered(&stage.say("EHLO a\r\n").await.lines);
    of_port_25.retain(|extension| extension != "DSN" && extension != "STARTTLS");
    assert!(of_port_25.contains(&format!("SIZE {MAX_SIZE}")));

    let before = offered(&desk.say("EHLO a\r\n").await.lines);
    let (auth, rest): (Vec<_>, Vec<_>) = before
        .into_iter()
        .partition(|line| line.starts_with("AUTH"));
    let [auth] = &auth[..] else {
        panic!("{auth:?}");
    };
    let mut mechanisms: Vec<_> = auth.split(' ').skip(1).collect();
    mechanisms.sort_unstable();
    assert_eq!(mechanisms, ["LOGIN", "PLAIN"]);
    let sorted = |mut lines: Vec<String>| {
        lines.sort_unstable();
        lines
    };
    assert_eq!(sorted(rest), sorted(of_port_25.clone()));
    let after = offered(&desk.submit("EHLO a\r\n").await.lines);
    assert_eq!(sorted(after), sorted(of_port_25));
}

#[tokio::test]
async fn a_client_signs_in_in_every_way_there_is() {
    let (_scratch, desk) = desk("ways").await;
    let encoded = |text: &str| STANDARD.encode(text);
    let acts_for = encoded(&format!("{LOGIN}\0{LOGIN}\0{SECRET}"));
    let response = encoded(&format!("\0{LOGIN}\0{SECRET}"));
    let (login, secret) = (encoded(LOGIN), encoded(SECRET));
    for (said, asked) in [
        (plain(LOGIN, SECRET), vec![]),
        (format!("AUTH PLAIN {acts_for}\r\n"), vec![]),
        (format!("auth plain\r\n{response}\r\n"), vec![""]),
        (
            format!("AUTH LOGIN\r\n{login}\r\n{secret}\r\n"),
            vec!["Username:", "Password:"],
        ),
        (
            format!("AUTH LOGIN {login}\r\n{secret}\r\n"),
            vec!["Password:"],
        ),
    ] {
        let heard = desk.say(&format!("EHLO a\r\n{said}")).await;
        let challenges = heard
            .lines
            .iter()
            .filter_map(|line| line.strip_prefix("334 "));
        let challenges: Vec<_> = challenges
            .map(|text| String::from_utf8(STANDARD.decode(text).expect("base64")).expect("text"))
            .collect();
        assert_eq!(challenges, asked, "{said}");
        let codes = heard.codes();
        assert_eq!(
            codes.last().map(|code| &**code),
            Some("235 2.7.0"),
            "{said}"
        );
        assert_eq!(heard.events, [SubmissionEvent::SignedIn]);
    }
}

#[tokio::test]
async fn a_sign_in_that_opens_nothing_says_why_when_the_client_can_tell() {
    let (_scratch, desk) = desk("refused").await;
    let encoded = |text: &str| STANDARD.encode(text);
    let long = "A".repeat(1 << 16);
    for (said, code) in [
        (plain(LOGIN, "wrong"), "535 5.7.8"),
        (plain("nobody", SECRET), "535 5.7.8"),
        (plain("user01@example.org", SECRET), "535 5.7.8"),
        // To act for somebody else, without a password, and no text.
        (
            format!("AUTH PLAIN {}\r\n", encoded("other\0shop\0correct")),
            "535 5.7.8",
        ),
        (format!("AUTH PLAIN {}\r\n", encoded("shop")), "535 5.7.8"),
        ("AUTH PLAIN AP/+AP/+\r\n".to_owned(), "535 5.7.8"),
        ("AUTH PLAIN =\r\n".to_owned(), "535 5.7.8"),
        ("AUTH CRAM-MD5\r\n".to_owned(), "504 5.5.4"),
        ("AUTH X-UNHEARD-OF\r\n".to_owned(), "504 5.5.4"),
        ("AUTH PLAIN a\r\n".to_owned(), "501 5.5.2"),
        ("AUTH LOGIN\r\n!\r\n".to_owned(), "501 5.5.2"),
        ("AUTH PLAIN\r\n*\r\n".to_owned(), "501 5.7.0"),
        ("AUTH LOGIN\r\n*\r\n".to_owned(), "501 5.7.0"),
        (
            format!("AUTH LOGIN\r\n{}\r\n*\r\n", encoded(LOGIN)),
            "501 5.7.0",
        ),
        (format!("AUTH PLAIN {long}\r\n"), "500 5.5.6"),
        (format!("AUTH LOGIN\r\n{long}\r\n"), "500 5.5.6"),
    ] {
        let shown = &said[..said.len().min(40)];
        let heard = desk.say(&format!("EHLO a\r\n{said}{READY}")).await;
        let codes = heard.codes();
        let end = codes.len() - 3;
        assert_eq!(codes[end], code, "{shown}");
        // The session goes on, and the client is not signed in.
        assert_eq!(codes[end + 1..], ["530 5.7.0"; 2], "{shown}");
        assert!(!heard.events.contains(&SubmissionEvent::SignedIn));
        let is_counted = heard.events.contains(&SubmissionEvent::SignInRefused);
        assert_eq!(is_counted, code == "535 5.7.8", "{shown}");
    }
    for (refusal, code, told) in [
        (SubmissionRefusal::Refused, "535 5.7.8", "Wrong"),
        (SubmissionRefusal::Unavailable, "454 4.7.0", "now"),
        (
            SubmissionRefusal::Limited {
                wait: Duration::from_millis(61_001),
            },
            "454 4.7.0",
            "62 seconds",
        ),
    ] {
        *desk.site.refusal.lock().unwrap() = Some(refusal);
        let heard = desk.say(&sign_in()).await;
        let last = heard.lines.last().expect("a reply");
        assert!(last.starts_with(code) && last.contains(told), "{last}");
    }
}

#[tokio::test]
async fn nobody_signs_in_out_of_turn() {
    let (_scratch, desk) = desk("turn").await;
    let auth = plain(LOGIN, SECRET);
    for before in ["", "HELO a\r\n"] {
        let heard = desk.say(&format!("{before}{auth}")).await;
        assert_eq!(heard.codes().last().expect("a reply"), "503 5.5.1");
    }
    let heard = desk.submit(&auth).await;
    assert_eq!(heard.codes(), ["503 5.5.1"]);
    let heard = desk.submit(&format!("{READY}{auth}")).await;
    assert_eq!(heard.codes(), ["250 2.1.0", "250 2.1.5", "503 5.5.1"]);
    // Who signed in stays so.
    let heard = desk.submit(&format!("EHLO b\r\n{}", data(MESSAGE))).await;
    assert_eq!(heard.queued[0].hello, "b");
}

#[tokio::test]
async fn a_client_that_fails_to_sign_in_loses_its_session() {
    let (_scratch, desk) = desk("failed").await;
    for refusal in [
        SubmissionRefusal::Refused,
        SubmissionRefusal::Limited {
            wait: Duration::from_secs(1),
        },
    ] {
        *desk.site.refusal.lock().unwrap() = Some(refusal);
        let auth = plain(LOGIN, SECRET).repeat(SUBMISSION_SIGN_INS_FAILED_MAX + 2);
        let heard = desk.say(&format!("EHLO a\r\n{auth}")).await;
        let codes = heard.codes();
        assert_eq!(codes.len(), 2 + SUBMISSION_SIGN_INS_FAILED_MAX + 1);
        assert_eq!(codes.last().expect("a reply"), "421 4.7.0");
        let last = heard.events.last();
        assert_eq!(last, Some(&SubmissionEvent::TooManyFailedSignIns));
    }
}

#[tokio::test]
async fn nobody_sends_without_signing_in() {
    let (_scratch, desk) = desk("stranger").await;
    let chunk = "MAIL FROM:<>\r\n";
    let said = format!(
        "EHLO a\r\n{READY}DATA\r\nBDAT {} LAST\r\n{chunk}NOOP\r\n",
        chunk.len()
    );
    let heard = desk.say(&said).await;
    let mut expected = vec!["220", "250"];
    // The chunk is read, and is no command.
    expected.extend(["530 5.7.0"; 4]);
    expected.push("250 2.0.0");
    assert_eq!(heard.codes(), expected);
    assert_eq!(heard.queued, []);
}

#[tokio::test]
async fn who_an_identity_writes_as_and_to_is_checked_at_each_step() {
    let (_scratch, desk) = desk("steps").await;
    let long = format!("X: {}\r\n", "a".repeat(900));
    let taken = ["250 2.1.0", "250 2.1.5", "354"];
    let refused = |code| [&taken[..], &[code]].concat();
    let mail = |rest: &str| format!("MAIL FROM:<{SENDER}>{rest}\r\n");
    let rcpt = |to: &str| format!("{}RCPT TO:{to}\r\n", mail(""));
    for (said, codes) in [
        (data(MESSAGE), refused(STORED)),
        (mail(&format!(" SIZE={}", MAX_SIZE + 1)), vec!["552 5.3.4"]),
        (mail(&format!(" SIZE={MAX_SIZE}")), vec!["250 2.1.0"]),
        (mail(" AUTH=somebody@example.net"), vec!["250 2.1.0"]),
        (mail(" RET=HDRS"), vec!["555 5.5.4"]),
        (mail(" ENVID=a"), vec!["555 5.5.4"]),
        (mail(" BODY=BINARYMIME"), vec!["555 5.5.4"]),
        ("MAIL FROM:<>\r\n".to_owned(), vec!["550 5.7.1"]),
        (
            "MAIL FROM:<other@example.org>\r\n".to_owned(),
            vec!["550 5.7.1"],
        ),
        (
            format!("MAIL FROM:<{SENDER_OF_A_PATTERN}>\r\n"),
            vec!["250 2.1.0"],
        ),
        (rcpt("<a@[192.0.2.1]>"), vec!["250 2.1.0", "550 5.1.2"]),
        (rcpt("<postmaster>"), vec!["250 2.1.0", "550 5.1.2"]),
        (rcpt("<a@localhost>"), vec!["250 2.1.0", "550 5.1.2"]),
        (rcpt("<nobody@example.org>"), vec!["250 2.1.0", "550 5.1.1"]),
        (rcpt("<closed@example.org>"), vec!["250 2.1.0", "550 5.2.1"]),
        (rcpt("<abuse@example.org>"), vec!["250 2.1.0", "451 4.3.0"]),
        (rcpt("<user02@example.org>"), vec!["250 2.1.0", "250 2.1.5"]),
        (
            rcpt("<a@elsewhere.example>"),
            vec!["250 2.1.0", "250 2.1.5"],
        ),
        (
            rcpt("<caf\u{e9}@elsewhere.example>"),
            vec!["250 2.1.0", "553 5.6.7"],
        ),
        (
            rcpt("<a@elsewhere.example> NOTIFY=NEVER"),
            vec!["250 2.1.0", "555 5.5.4"],
        ),
        (data("no field\r\n\r\n"), refused("554 5.6.0")),
        (data("Subject: a\r\n\r\n"), refused("554 5.6.0")),
        (
            data(&format!("From: {SENDER}\r\nFrom: {SENDER}\r\n\r\n")),
            refused("554 5.6.0"),
        ),
        (
            data(&format!("From: {SENDER}, {SENDER}\r\n\r\n")),
            refused("554 5.6.0"),
        ),
        (
            data("From: other@example.org\r\n\r\n"),
            refused("550 5.7.1"),
        ),
        (
            data(&format!("From: {SENDER_OF_A_PATTERN}\r\n\r\n")),
            refused(STORED),
        ),
        (data(&long.repeat(2)), refused("552 5.3.4")),
    ] {
        let heard = desk.submit(&said).await;
        assert_eq!(heard.codes(), codes, "{said}");
        let is_stored = codes.contains(&STORED);
        assert_eq!(heard.queued.len(), usize::from(is_stored), "{said}");
    }
}

#[tokio::test]
async fn a_refusal_names_what_the_operator_can_change() {
    let (_scratch, desk) = desk("reasons").await;
    let reason = async |said: &str| desk.submit(said).await.lines.pop().expect("a reply");
    let sender = reason("MAIL FROM:<other@example.org>\r\n").await;
    let null = reason("MAIL FROM:<>\r\n").await;
    let from = reason(&data("From: other@example.org\r\n\r\n")).await;
    assert!(sender.contains("MAIL") && null.contains("empty") && from.contains("From"));
    for (header, told) in [
        ("no field\r\n\r\n", "no header field"),
        ("\r\n", "no From"),
        (
            "From: shop@example.org\r\nFrom: shop@example.org\r\n\r\n",
            "more than one From",
        ),
        ("From: team:;\r\n\r\n", "not one mailbox"),
    ] {
        let last = reason(&data(header)).await;
        assert!(last.contains(told), "{last}");
    }
    for period in SendingPeriod::ALL {
        for (none, code) in [
            (NoPlaces::Ever(period), "554 5.5.3 "),
            (NoPlaces::Now(period), "451 4.7.1 "),
        ] {
            *desk.site.look.lock().unwrap() = Err(none);
            for said in [
                format!("{READY}DATA\r\n"),
                format!("{READY}BDAT 1 LAST\r\na"),
            ] {
                let last = reason(&said).await;
                assert!(last.starts_with(code), "{last}");
                assert!(last.contains(period.name()), "{last}");
            }
            // Others took them while the message came.
            *desk.site.look.lock().unwrap() = Ok(());
            *desk.site.outcome.lock().unwrap() = Submitted::NoPlaces(none);
            let last = reason(&data(MESSAGE)).await;
            assert!(last.starts_with(code) && last.contains(period.name()));
            *desk.site.outcome.lock().unwrap() = Submitted::Stored;
        }
    }
    for (outcome, code) in [
        (Submitted::RecipientGone, "451 4.1.1 "),
        (Submitted::NotStored, "451 4.3.0 "),
    ] {
        *desk.site.outcome.lock().unwrap() = outcome;
        let last = reason(&data(MESSAGE)).await;
        assert!(last.starts_with(code), "{last}");
    }
}

#[tokio::test]
async fn while_no_mail_leaves_only_those_who_are_here_are_written_to() {
    let (_scratch, desk) = desk("off").await;
    desk.site.is_sending.store(false, Ordering::Relaxed);
    let heard = desk
        .submit(
            "MAIL FROM:<shop@example.org>\r\nRCPT TO:<a@elsewhere.example>\r\nDATA\r\n\
             RCPT TO:<user01@example.org>\r\n",
        )
        .await;
    let expected = ["250 2.1.0", "451 4.3.2", "451 4.3.0", "250 2.1.5"];
    assert_eq!(heard.codes(), expected);
}

#[tokio::test]
async fn an_address_counts_once_and_one_too_many_leaves_the_others() {
    let (_scratch, desk) = desk("per-message").await;
    desk.site.attributes.lock().unwrap().limits.per_message = 2;
    let named = [
        "user01@example.org",
        "USER01@Example.org",
        "a@elsewhere.example",
        "b@elsewhere.example",
        "\"a\"@elsewhere.example",
    ];
    let named = named.map(|to| format!("RCPT TO:<{to}>\r\n")).concat();
    let message = format!("MAIL FROM:<{SENDER}>\r\n{named}DATA\r\n{MESSAGE}.\r\n");
    let heard = desk.submit(&message).await;
    let expected = [
        "250 2.1.0",
        "250 2.1.5",
        "250 2.1.5",
        "250 2.1.5",
        "452 4.5.3",
        "250 2.1.5",
        "354",
        STORED,
    ];
    assert_eq!(heard.codes(), expected);
    assert!(heard.lines[4].contains("2 recipients"), "{heard:?}");
    let queued = &heard.queued[0];
    assert_eq!(
        queued.recipients,
        ["user01@example.org", "a@elsewhere.example"]
    );
    assert_eq!(*desk.site.looked_for.lock().unwrap(), [2]);
}

/// An operator who changes an identity changes its next message.
#[tokio::test]
async fn a_message_has_the_rights_of_its_start() {
    let (_scratch, desk) = desk("rights").await;
    let mut talk = desk.open_signed_in().await;
    talk.say(READY, "250 2.1.5").await;
    let before = {
        let mut attributes = desk.site.attributes.lock().unwrap();
        attributes
            .senders
            .retain(|sender| sender.to_string() != SENDER);
        attributes.limits
    };
    talk.say("DATA\r\n", "354").await;
    talk.say(&format!("{MESSAGE}.\r\n"), STORED).await;
    assert_eq!(desk.site.queued.lock().unwrap()[0].limits, before);
    talk.say(READY, "550 5.7.1").await;
}

#[tokio::test]
async fn what_leaves_says_nothing_of_the_client_nor_of_blind_recipients() {
    let (_scratch, desk) = desk("header").await;
    let came = format!(
        "Received: from app.example ([{PEER}]) by relay.example;\r\n Fri, 1 Jan 2027 00:00:00 +0000\r\n\
         Received: from other.example ([198.51.100.1])\r\nX-Originating-IP: [{PEER}]\r\n\
         Bcc: a@elsewhere.example,\r\n b@elsewhere.example\r\nFrom: Shop <{SENDER}>\r\n\
         Resent-Bcc: c@elsewhere.example\r\nX-Odd:  kept \t\r\n\r\nBcc: in the body\r\n"
    );
    let date = Rfc5322(NOW_UNIX_MS);
    let left = format!(
        "Date: {date}\r\nMessage-ID: <{SOME_ID}@example.org>\r\n\
         Received: from other.example ([198.51.100.1])\r\nFrom: Shop <{SENDER}>\r\n\
         X-Odd:  kept \t\r\n\r\nBcc: in the body\r\n"
    );
    for (parameter, transport) in [("", "ESMTPSA"), (" SMTPUTF8", "UTF8SMTPSA")] {
        let heard = desk
            .submit(&format!(
                "MAIL FROM:<{SENDER}>{parameter}\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n{came}.\r\n"
            ))
            .await;
        let [queued] = &heard.queued[..] else {
            panic!("{heard:?}");
        };
        assert_eq!(String::from_utf8_lossy(&queued.text), left);
        let by = format!(
            "by {MAIL_HOST} with {transport} id {SOME_ID} tls TLS_AES_256_GCM_SHA384 \
             group X25519MLKEM768 (TLSv1.3);"
        );
        assert_eq!(queued.received, [by, date.to_string()]);
        assert_eq!(queued.identity, identity());
        assert_eq!(queued.smtputf8, !parameter.is_empty());
        assert_eq!(queued.hello, "app.example");
    }
    // The domain of a `Message-ID` is that of `From`, not of the sender.
    let heard = desk
        .submit(&data(&format!("From: {SENDER_OF_A_PATTERN}\r\n\r\n")))
        .await;
    let text = String::from_utf8_lossy(&heard.queued[0].text).into_owned();
    assert!(text.contains("@example.net>\r\nFrom:"), "{text}");
}

#[tokio::test]
async fn the_last_line_of_a_message_ends() {
    let (_scratch, desk) = desk("last-line").await;
    let kept = format!("Date: x\r\nMessage-ID: x\r\nFrom: {SENDER}");
    for (came, left) in [
        (format!("{kept}\r\n\r\nb"), format!("{kept}\r\n\r\nb\r\n")),
        (
            format!("{kept}\r\n\r\nb\r\n"),
            format!("{kept}\r\n\r\nb\r\n"),
        ),
        (format!("{kept}\r\n\r\n"), format!("{kept}\r\n\r\n")),
        (format!("{kept}\r\n"), format!("{kept}\r\n")),
        (kept.clone(), format!("{kept}\r\n")),
    ] {
        // The end in a chunk of its own, and an empty one after it.
        let (start, end) = came.split_at(came.len() - 1);
        let said = format!(
            "{READY}BDAT {}\r\n{start}BDAT 1\r\n{end}BDAT 0 LAST\r\n",
            start.len()
        );
        let heard = desk.submit(&said).await;
        let [queued] = &heard.queued[..] else {
            panic!("{came:?}: {heard:?}");
        };
        assert_eq!(String::from_utf8_lossy(&queued.text), left);
    }
}

#[tokio::test]
async fn no_end_of_a_message_hides_a_second_one() {
    let (scratch, desk) = desk("smuggling").await;
    for end in SMUGGLING {
        let stream = format!("{READY}DATA\r\nFrom: {SENDER}\r\n");
        let second = smuggled(end, "user02@example.org");
        let heard = desk.submit(&format!("{stream}{second}")).await;
        assert_eq!(heard.codes().last().expect("a reply"), "554 5.6.0");
        assert_eq!(heard.events.last(), Some(&SubmissionEvent::InvalidFraming));
        assert_eq!(heard.queued, [], "{end:?}");
    }
    scratch.assert_spool_is_empty();
}

/// The fuzzer hears many more sessions than an address may guess recipients.
#[tokio::test]
async fn a_session_that_is_judged_waits_for_no_guess_of_the_ones_before() {
    let (_scratch, desk) = desk("judged-anew").await;
    let guess = "RCPT TO:<nobody@example.org>\r\n";
    let guesses = SMTP_RECIPIENTS_REFUSED_MAX - 1;
    let said = format!("MAIL FROM:<shop@example.org>\r\n{}", guess.repeat(guesses));
    let judged = async {
        for _ in 0..=SMTP_GUESSES_MAX / guesses {
            desk.assert_sound(said.as_bytes(), &[said.as_bytes()]).await;
        }
    };
    let judged = tokio::time::timeout(SMTP_GUESS_WAIT, judged).await;
    assert!(judged.is_ok(), "a refusal waited");
}

/// Each record is one read.
#[tokio::test]
async fn the_replies_are_the_same_wherever_the_stream_is_cut() {
    let (scratch, desk) = desk("cuts").await;
    let is_traced = |(_, said): &(&str, &str)| said.contains(&format!("[{PEER}]"));
    assert!(SUBMISSIONS.iter().any(is_traced), "no trace to take out");
    for (name, said) in SUBMISSIONS {
        let bytes: Vec<&[u8]> = said.as_bytes().chunks(1).collect();
        desk.assert_sound(said.as_bytes(), &bytes).await;
        for at in 1..said.len() {
            let (first, second) = said.as_bytes().split_at(at);
            let heard = desk.assert_sound(said.as_bytes(), &[first, second]).await;
            assert!(!heard.lines.is_empty(), "{name}");
        }
    }
    // So are those of a sign-in.
    let login = STANDARD.encode(LOGIN);
    let said =
        format!("EHLO a\r\nAUTH LOGIN\r\n{login}\r\n!\r\nAUTH PLAIN\r\n*\r\nAUTH LOGIN\r\na\n");
    let whole = desk.say(&said).await;
    assert_eq!(whole.events, [SubmissionEvent::InvalidFraming]);
    for at in 1..said.len() {
        let (first, second) = said.as_bytes().split_at(at);
        assert_eq!(desk.hear(&[first, second], false).await, whole, "{at}");
    }
    scratch.assert_spool_is_empty();
}

#[tokio::test]
async fn an_access_that_is_over_ends_its_session() {
    // Nothing under way, a transaction, and a message coming in.
    for (name, said, last) in [
        ("idle", "NOOP\r\n", "250"),
        ("transaction", READY, "250 2.1.5"),
        ("message", &*format!("{READY}DATA\r\nFrom: "), "354"),
    ] {
        let (scratch, desk) = desk(&format!("over-{name}")).await;
        let mut talk = desk.open_signed_in().await;
        talk.say(said, last).await;
        desk.site.revoked.cancel();
        let heard = talk.hear_the_end().await;
        assert!(heard.starts_with("421 4.7.0 "), "{name}: {heard}");
        assert_eq!(heard.lines().count(), 1, "{name}: {heard}");
        let events = desk.gather(Vec::new()).events;
        assert_eq!(events.last(), Some(&SubmissionEvent::AccessEnded));
        scratch.assert_spool_is_empty();
    }
}

/// It would send the message again, and hear the same then.
#[tokio::test(start_paused = true)]
async fn a_client_whose_message_is_refused_hears_it_before_its_session_ends() {
    let (_scratch, desk) = desk("over-refused").await;
    let too_large = "a\r\n".repeat(MAX_SIZE);
    let mut talk = desk.open_signed_in().await;
    talk.say(&format!("{READY}DATA\r\n"), "354").await;
    talk.tell(&format!("{MESSAGE}{too_large}")).await;
    // The time goes by once the session has read it all.
    tokio::time::sleep(Duration::from_secs(1)).await;
    desk.site.revoked.cancel();
    let heard = talk.hear_the_end().await;
    let codes: Vec<_> = heard.lines().map(|line| &line[..9]).collect();
    assert_eq!(codes, ["552 5.3.4", "421 4.7.0"], "{heard}");
}

/// Its mail for the others would stop there, each time it comes.
#[tokio::test]
async fn a_stale_list_costs_an_application_no_session() {
    let (_scratch, desk) = desk("stale").await;
    let gone = "RCPT TO:<closed@example.org>\r\n".repeat(2 * SMTP_RECIPIENTS_REFUSED_MAX);
    let heard = desk
        .submit(&format!(
            "MAIL FROM:<{SENDER}>\r\n{gone}RCPT TO:<user01@example.org>\r\nDATA\r\n{MESSAGE}.\r\n"
        ))
        .await;
    let codes = heard.codes();
    let refused = codes.iter().filter(|code| code.starts_with("550 "));
    assert_eq!(refused.count(), 2 * SMTP_RECIPIENTS_REFUSED_MAX);
    assert_eq!(codes.last().expect("a reply"), STORED);
}

/// Names each of `recipients`, in one transaction.
fn named(recipients: impl IntoIterator<Item = String>) -> String {
    let lines = recipients
        .into_iter()
        .map(|to| format!("RCPT TO:<{to}>\r\n"));
    format!("MAIL FROM:<{SENDER}>\r\n{}", lines.collect::<String>())
}

#[tokio::test]
async fn a_suppressed_recipient_is_refused_with_the_reason_and_the_others_proceed() {
    let (_scratch, desk) = desk("suppressed").await;
    desk.site.attributes.lock().unwrap().limits.per_message = 2;
    let to = ["user01@example.org", GONE, "a@elsewhere.example"];
    let said = named(to.map(str::to_owned)) + &format!("DATA\r\n{MESSAGE}.\r\n");
    let heard = desk.submit(&said).await;
    assert_eq!(
        heard.lines[2],
        "550 5.7.1 The Suppression list of this identity has this recipient (invalid-address) \
         until 1970-01-01 00:00:00 UTC"
    );
    // It takes no place of the two the message has, nor one of the limits.
    assert_eq!(heard.codes()[3], "250 2.1.5");
    assert_eq!(*desk.site.looked_for.lock().unwrap(), [2]);
    let [queued] = &heard.queued[..] else {
        panic!("{heard:?}");
    };
    assert_eq!(queued.recipients, [to[0], to[2]]);
    assert_eq!(queued.suppressed, [GONE]);
    assert!(desk.site.noted.lock().unwrap().is_empty(), "twice");
}

/// What the application learns of an unsubscribe: it has no end to wait for.
#[tokio::test]
async fn a_recipient_who_unsubscribed_is_refused_without_an_end() {
    let (_scratch, desk) = desk("unsubscribed").await;
    let said = named([UNSUBSCRIBED, "a@elsewhere.example"].map(str::to_owned));
    let heard = desk.submit(&format!("{said}DATA\r\n{MESSAGE}.\r\n")).await;
    assert_eq!(
        heard.lines[1],
        "550 5.7.1 The Suppression list of this identity has this recipient (unsubscribed)"
    );
    let [queued] = &heard.queued[..] else {
        panic!("{heard:?}");
    };
    assert_eq!(queued.recipients, ["a@elsewhere.example"]);
    assert_eq!(queued.suppressed, [UNSUBSCRIBED]);
}

/// Each way a transaction without a message stored ends.
#[tokio::test]
async fn what_was_refused_is_noted_once_when_there_is_no_message() {
    let (_scratch, desk) = desk("noted").await;
    let gone = named([GONE.to_owned(), "Gone@Elsewhere.example".to_owned()]);
    let with_one =
        |message: &str| format!("{gone}RCPT TO:<user01@example.org>\r\nDATA\r\n{message}.\r\n");
    let all_refused = desk.submit(&format!("{gone}DATA\r\n")).await;
    assert_eq!(
        all_refused.codes(),
        ["250 2.1.0", "550 5.7.1", "550 5.7.1", "554 5.5.1"]
    );
    for (said, outcome) in [
        (gone.clone() + "RSET\r\n", Submitted::Stored),
        (gone.clone() + "QUIT\r\n", Submitted::Stored),
        (gone.clone() + "EHLO a\r\n", Submitted::Stored),
        (with_one("no field\r\n\r\n"), Submitted::Stored),
        (with_one(MESSAGE), Submitted::NotStored),
    ] {
        desk.site.noted.lock().unwrap().clear();
        *desk.site.outcome.lock().unwrap() = outcome;
        let heard = desk.submit(&said).await;
        assert!(heard.queued.is_empty(), "{said}");
        let noted = desk.site.noted.lock().unwrap().clone();
        assert_eq!(noted, [[GONE]], "{said}");
    }
}

/// An application with an old list, which sends to the others all the same.
#[tokio::test]
async fn suppressed_recipients_close_no_session_and_each_is_recorded() {
    const MOST: usize = SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX;
    let (_scratch, desk) = desk("old-list").await;
    let gone = (0..=MOST).map(|number| format!("gone{number:03}@elsewhere.example"));
    let said = named(gone.clone()) + "NOOP\r\n" + &named([]).replace("MAIL", "RSET\r\nMAIL");
    let heard = desk.submit(&said).await;
    let codes = heard.codes();
    assert_eq!(
        codes.iter().filter(|code| *code == "550 5.7.1").count(),
        MOST
    );
    // It is named again, in the next transaction.
    assert_eq!(codes[MOST + 1], "452 4.5.3");
    assert_eq!(codes.last().expect("a reply"), "250 2.1.0");
    let noted = desk.site.noted.lock().unwrap().clone();
    assert_eq!(noted, [gone.take(MOST).collect::<Vec<_>>()]);
}

/// An application with an old list, which sends a message to each address.
#[tokio::test]
async fn messages_to_suppressed_recipients_alone_close_no_session() {
    const MOST: usize = SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX;
    let (_scratch, desk) = desk("one-each").await;
    let one = named([GONE.to_owned()]) + "DATA\r\nRSET\r\n";
    let heard = desk.submit(&one.repeat(MOST)).await;
    let codes = heard.codes();
    assert_eq!(codes.len(), 4 * MOST, "{:?}", codes.last());
    assert_eq!(codes[codes.len() - 4..], codes[..4]);

    // A message has them start again. All the same there is an end.
    let more = one.repeat(MOST) + &data(MESSAGE) + &one.repeat(MOST + SMTP_IDLE_COMMANDS_MAX);
    let codes = desk.submit(&more).await.codes();
    assert!(codes.len() > 4 * 2 * MOST, "{}", codes.len());
    assert!(codes.len() < 4 * (2 * MOST + SMTP_IDLE_COMMANDS_MAX / 2));
    assert_eq!(codes.last().expect("a reply"), "421 4.7.0");

    // Nothing else a client says is for nothing.
    let talks = named([GONE.to_owned()]) + "NOOP\r\nNOOP\r\nDATA\r\nRSET\r\n";
    let closed = named(["nobody@elsewhere".to_owned()]) + "RSET\r\n";
    let mixed = named([GONE.to_owned(), "nobody@elsewhere".to_owned()]) + "RSET\r\n";
    for said in [talks, closed, mixed] {
        let codes = desk
            .submit(&said.repeat(SMTP_IDLE_COMMANDS_MAX))
            .await
            .codes();
        assert_eq!(codes.last().expect("a reply"), "421 4.7.0", "{said}");
    }
}

#[tokio::test]
async fn while_the_list_cannot_be_read_nobody_is_taken_or_refused_for_good() {
    let (_scratch, desk) = desk("unread-list").await;
    desk.site.is_list_read.store(false, Ordering::Relaxed);
    let heard = desk.submit(&(named([GONE.to_owned()]) + "DATA\r\n")).await;
    assert_eq!(heard.codes(), ["250 2.1.0", "451 4.3.0", "451 4.3.0"]);
    assert!(desk.site.noted.lock().unwrap().is_empty());
}

/// A client has ten minutes of patience, whatever its message waits for.
#[tokio::test(start_paused = true)]
async fn all_the_waits_of_a_message_have_one_end() {
    // As much as the headers of four messages leave too little for a fifth.
    let line = format!("X: {}\r\n", "a".repeat(900));
    let lines = (OUTGOING_HEADER_MAX_BYTES - MESSAGE.len()) / line.len();
    let long = data(&(line.repeat(lines) + MESSAGE));
    for (waits, last) in [
        (SMTP_DELIVERY_TIMEOUT - Duration::from_secs(60), STORED),
        (SMTP_DELIVERY_TIMEOUT + Duration::from_secs(60), "451 4.3.0"),
    ] {
        let (_scratch, desk) = desk(&format!("waits-{}", waits.as_secs())).await;
        desk.site.max_message_size.store(1 << 20, Ordering::Relaxed);
        let gate = tokio_util::sync::CancellationToken::new();
        *desk.site.gate.lock().unwrap() = Some(gate.clone());
        let mut holding = Vec::new();
        for number in 1..=4 {
            let mut talk = desk.open_signed_in().await;
            talk.tell(&long).await;
            while desk.site.waiting.load(Ordering::Relaxed) < number {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            holding.push(talk);
        }
        let mut fifth = desk.open_signed_in().await;
        fifth.tell(&long).await;
        tokio::time::sleep(waits).await;
        assert_eq!(desk.site.waiting.load(Ordering::Relaxed), 4, "it waits");
        gate.cancel();
        let heard = fifth.hear(last).await;
        assert!(heard.lines().any(|line| line.starts_with(last)), "{heard}");
        let given_up_at = desk.site.given_up_at.lock().unwrap().clone();
        for at in &given_up_at {
            let later = at.duration_since(given_up_at[0]);
            assert!(later < Duration::from_secs(60), "{later:?}");
        }
        assert_eq!(given_up_at.len(), if last == STORED { 5 } else { 4 });
    }
}

#[tokio::test]
async fn a_message_handed_over_has_its_answer_when_the_access_ends() {
    let (_scratch, desk) = desk("over-handed").await;
    let gate = tokio_util::sync::CancellationToken::new();
    *desk.site.gate.lock().unwrap() = Some(gate.clone());
    let mut talk = desk.open_signed_in().await;
    talk.tell(&format!("{}NOOP\r\n", data(MESSAGE))).await;
    while desk.site.waiting.load(Ordering::Relaxed) == 0 {
        tokio::task::yield_now().await;
    }
    desk.site.revoked.cancel();
    gate.cancel();
    let heard = talk.hear_the_end().await;
    let last: Vec<_> = heard.lines().skip(3).map(|line| &line[..9]).collect();
    assert_eq!(last, ["250 2.0.0", "421 4.7.0"], "{heard}");
    assert_eq!(desk.site.queued.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_identity_has_so_many_sessions_and_a_client_one_place() {
    let (_scratch, desk) = desk("sessions").await;
    let stranger = desk.open().await;
    assert_eq!(desk.strangers(), 1);
    let mut talks = Vec::new();
    for _ in 0..SUBMISSION_SESSIONS_PER_IDENTITY_MAX {
        talks.push(desk.open_signed_in().await);
    }
    assert_eq!(desk.strangers(), 1, "who signed in is no stranger");
    let heard = desk.say(&format!("{}NOOP\r\n", sign_in())).await;
    assert_eq!(heard.codes(), ["220", "250", "454 4.7.0", "250 2.0.0"]);
    assert_eq!(heard.events.last(), Some(&SubmissionEvent::TooManySessions));
    let mut left = talks.pop().expect("one");
    left.tell("QUIT\r\n").await;
    left.hear_the_end().await;
    desk.submit("NOOP\r\n").await;
    drop(stranger.stream);
    stranger.session.await.expect("no panic");
    assert_eq!(desk.strangers(), 0);
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "reads the paused time of the test, which is that of the timers"
)]
async fn a_client_has_a_minute_to_sign_in_and_then_the_time_of_a_session() {
    let (_scratch, desk) = desk("time").await;
    let wrong = format!("EHLO a\r\n{}", plain(LOGIN, "wrong"));
    for (said, limit, event) in [
        (
            "",
            SUBMISSION_SIGN_IN_TIMEOUT,
            SubmissionEvent::SignInTimedOut,
        ),
        (
            &*wrong,
            SUBMISSION_SIGN_IN_TIMEOUT,
            SubmissionEvent::SignInTimedOut,
        ),
        (
            "AUTH",
            SUBMISSION_SIGN_IN_TIMEOUT,
            SubmissionEvent::SignInTimedOut,
        ),
    ] {
        let start = Instant::now();
        let heard = desk.hear(&[said.as_bytes()], true).await;
        assert_eq!(heard.codes().last().expect("a reply"), "421 4.4.2");
        assert_eq!(heard.events.last(), Some(&event));
        let took = start.elapsed();
        assert!(took >= limit && took < 2 * limit, "{took:?}");
    }
    // A client that keeps talking, signed in.
    let mut talk = desk.open_signed_in().await;
    let start = Instant::now();
    while start.elapsed() < SMTP_SESSION_TIMEOUT - Duration::from_secs(120) {
        tokio::time::sleep(Duration::from_secs(60)).await;
        talk.say("NOOP\r\n", "250").await;
    }
    let heard = talk.hear_the_end().await;
    assert!(heard.starts_with("421 4.4.2 "), "{heard}");
    assert!(start.elapsed() >= SMTP_SESSION_TIMEOUT);
}

/// Has `event` happen, on a server of its own.
async fn provoke(event: SubmissionEvent) -> submitting::Heard {
    let (_scratch, desk) = desk(&format!("event-{event:?}")).await;
    let site = &desk.site;
    let to_a_stranger = "MAIL FROM:<shop@example.org>\r\nRCPT TO:<a@elsewhere.example>\r\n";
    let unknown = "RCPT TO:<nobody@example.org>\r\n";
    let period = |period| {
        *site.look.lock().unwrap() = Err(NoPlaces::Now(period));
        format!("{READY}DATA\r\n")
    };
    let refused = |refusal| {
        *site.refusal.lock().unwrap() = Some(refusal);
        sign_in()
    };
    let signed_in = |said: &str| format!("{}{said}", sign_in());
    let said = match event {
        SubmissionEvent::MessageStored => signed_in(&data(MESSAGE)),
        SubmissionEvent::MessageRefused | SubmissionEvent::HeaderRefused => {
            signed_in(&data("Subject: a\r\n\r\n"))
        }
        SubmissionEvent::MessageDeferred => {
            *site.outcome.lock().unwrap() = Submitted::NotStored;
            signed_in(&data(MESSAGE))
        }
        SubmissionEvent::SenderRefused => signed_in("MAIL FROM:<>\r\n"),
        SubmissionEvent::FromRefused => signed_in(&data("From: other@example.org\r\n\r\n")),
        SubmissionEvent::MinuteLimit => signed_in(&period(SendingPeriod::Minute)),
        SubmissionEvent::HourLimit => signed_in(&period(SendingPeriod::Hour)),
        SubmissionEvent::DayLimit => signed_in(&period(SendingPeriod::Day)),
        SubmissionEvent::RecipientRefused => {
            signed_in(&format!("MAIL FROM:<{SENDER}>\r\n{unknown}"))
        }
        SubmissionEvent::RecipientSuppressed => {
            signed_in(&format!("MAIL FROM:<{SENDER}>\r\nRCPT TO:<{GONE}>\r\n"))
        }
        SubmissionEvent::RecipientDeferred | SubmissionEvent::SendingOff => {
            site.is_sending.store(false, Ordering::Relaxed);
            signed_in(to_a_stranger)
        }
        SubmissionEvent::MessageLimit => {
            site.attributes.lock().unwrap().limits.per_message = 1;
            signed_in(&format!("{READY}RCPT TO:<user02@example.org>\r\n"))
        }
        SubmissionEvent::SignedIn => sign_in(),
        SubmissionEvent::SignInRefused => refused(SubmissionRefusal::Refused),
        SubmissionEvent::SignInLimited => refused(SubmissionRefusal::Limited {
            wait: Duration::ZERO,
        }),
        SubmissionEvent::SignInUnavailable => refused(SubmissionRefusal::Unavailable),
        SubmissionEvent::TooManySessions => {
            let mut talks = Vec::new();
            for _ in 0..SUBMISSION_SESSIONS_PER_IDENTITY_MAX {
                talks.push(desk.open_signed_in().await);
            }
            return desk.say(&sign_in()).await;
        }
        SubmissionEvent::TooManyFailedSignIns => {
            refused(SubmissionRefusal::Refused)
                + &plain(LOGIN, SECRET).repeat(SUBMISSION_SIGN_INS_FAILED_MAX)
        }
        SubmissionEvent::SignInTimedOut => return desk.hear(&[], true).await,
        SubmissionEvent::AccessEnded => {
            site.revoked.cancel();
            signed_in("NOOP\r\n")
        }
        SubmissionEvent::SessionPanicked => {
            site.is_broken.store(true, Ordering::Relaxed);
            signed_in(&format!("{READY}DATA\r\n"))
        }
        SubmissionEvent::TimedOut => return desk.hear(&[sign_in().as_bytes()], true).await,
        SubmissionEvent::TooManyCommands => "NOOP\r\n".repeat(SMTP_IDLE_COMMANDS_MAX + 1),
        SubmissionEvent::TooManyUnknownRecipients => {
            let guess = signed_in(&format!("MAIL FROM:<{SENDER}>\r\n{unknown}"));
            for _ in 0..SMTP_GUESSES_MAX {
                let heard = desk.say(&guess).await;
                assert!(!heard.events.contains(&event), "too early");
            }
            guess
        }
        SubmissionEvent::TooManyBytes => {
            let size = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX + 1;
            format!("BDAT {size}\r\n")
        }
        SubmissionEvent::InvalidFraming => "NOOP\n".to_owned(),
        SubmissionEvent::BytesBeforeTls => {
            return in_plaintext(&desk, "EHLO a\r\nSTARTTLS\r\nNOOP\r\n").await;
        }
        SubmissionEvent::HandshakeFailed => {
            let (mut peer, stream) = duplex(1 << 16);
            let talk = async {
                peer.write_all(b"EHLO a\r\n").await.expect("sent");
                let _ = peer.shutdown().await;
                let _ = peer.read_to_end(&mut Vec::new()).await;
            };
            tokio::join!(desk.serve(stream, SubmissionStart::Tls), talk);
            return desk.gather(Vec::new());
        }
    };
    desk.say(&said).await
}

#[tokio::test(start_paused = true)]
async fn every_event_is_counted_when_it_happens() {
    for &event in SubmissionEvent::ALL {
        let heard = provoke(event).await;
        assert!(heard.events.contains(&event), "{event:?}: {heard:?}");
        if event == SubmissionEvent::SignInTimedOut {
            assert!(!heard.events.contains(&SubmissionEvent::TimedOut));
        }
    }
}

/// A message that holds as much header as the server takes, and one more byte.
#[tokio::test]
async fn a_header_is_read_up_to_its_own_limit() {
    let scratch = Scratch::open("submission-long-header").await;
    let spool = scratch.store.spool();
    let desk = Desk::new(spool.clone());
    let kept = format!("Date: x\r\nMessage-ID: x\r\nFrom: {SENDER}\r\n");
    let line = format!("X: {}\r\n", "a".repeat(900));
    let mut header = kept + &line;
    while header.len() + line.len() + 4 <= OUTGOING_HEADER_MAX_BYTES {
        header += &line;
    }
    let rest = OUTGOING_HEADER_MAX_BYTES - header.len() - "X:\r\n\r\n".len();
    header += &format!("X:{}\r\n\r\n", "a".repeat(rest));
    assert_eq!(header.len(), OUTGOING_HEADER_MAX_BYTES);
    desk.site.max_message_size.store(1 << 20, Ordering::Relaxed);
    let heard = desk.submit(&data(&format!("{header}b\r\n"))).await;
    assert_eq!(heard.codes().last().expect("a reply"), STORED);
    assert_eq!(heard.queued[0].text, format!("{header}b\r\n").into_bytes());
    let heard = desk.submit(&data(&format!("X: a\r\n{header}"))).await;
    assert_eq!(heard.codes().last().expect("a reply"), "552 5.3.4");
    assert!(heard.lines.last().expect("a reply").contains("header"));
    assert!(heard.events.contains(&SubmissionEvent::HeaderRefused));
}

#[tokio::test]
async fn the_logs_name_the_identity_by_its_id_and_nobody_else() {
    let (_scratch, desk) = desk("logs").await;
    let (lines, _guards) = Lines::capture();
    for (said, told) in [
        (
            data("From: other@example.org\r\n\r\n"),
            "submission refused",
        ),
        (format!("{READY}DATA\r\nFrom: "), "submission given up"),
    ] {
        desk.submit(&said).await;
        let logged = lines.take();
        let of_it: Vec<_> = logged.lines().filter(|line| line.contains(told)).collect();
        let [line] = &of_it[..] else {
            panic!("{logged}");
        };
        assert!(line.contains(&format!("identity={}", identity())), "{line}");
        assert!(line.contains("id=\""), "{line}");
    }
    // Who stores a message has its line.
    desk.submit(&data(MESSAGE)).await;
    assert!(!lines.take().contains("submission"));
    desk.say(&format!("EHLO a\r\n{}", plain(LOGIN, "wrong-secret")))
        .await;
    desk.submit(&data("From: other@example.org\r\n\r\n")).await;
    let logged = lines.take();
    for private in [
        PEER.to_string().as_str(),
        "example",
        "wrong-secret",
        SECRET,
        &STANDARD.encode(format!("\0{LOGIN}\0{SECRET}")),
    ] {
        assert!(!logged.contains(private), "{private}: {logged}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_stops_finishes_the_message_and_starts_nothing() {
    let (_scratch, desk) = desk("drain").await;
    let mut receiving = desk.open_signed_in().await;
    receiving.say(&format!("{READY}DATA\r\n"), "354").await;
    let idle = desk.open_signed_in().await;
    desk.goodbye.cancel();
    assert!(idle.hear_the_end().await.starts_with("421 4.3.2 "));
    receiving.tell(&format!("{MESSAGE}.\r\nNOOP\r\n")).await;
    let heard = receiving.hear_the_end().await;
    let codes: Vec<_> = heard.lines().map(|line| &line[..9]).collect();
    assert_eq!(codes, ["250 2.0.0", "421 4.3.2"]);
}
