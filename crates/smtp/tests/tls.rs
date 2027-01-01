//! `STARTTLS`: what is offered, what goes over to the session after the
//! handshake, and what does not.

#![forbid(unsafe_code)]

mod client;
mod logs;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[path = "support/smuggling.rs"]
mod smuggling;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use client::connect;
use logs::Lines;
use scratch::Scratch;
use smuggling::{SMUGGLING, smuggled};
use support::{DIALOGUES, Heard, MAIL_HOST, PEER, RELAY, Stage, account, certificate, timed};
use tabellarius_smtp::{Event, Guesses, OpenSessions, Outcome, Server};
use tabellarius_spam::ClientCheck;
use tabellarius_tls::{PolicySource, PolicyText, ServerTls};
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    SMTP_COMMAND_TIMEOUT, SMTP_EXCESS_BYTES_MAX, SMTP_IDLE_COMMANDS_MAX, SMTP_LINGER,
    SMTP_MESSAGE_SIZE_MAX_BYTES, SMTP_RECIPIENTS_REFUSED_MAX, SMTP_SESSION_TIMEOUT,
    TLS_FAULT_LOG_INTERVAL, TLS_HANDSHAKE_TIMEOUT,
};
use tabellarius_types::peer::Peer;
use tabellarius_types::utc::Rfc5322;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::{TcpListener, TcpSocket};
use tokio::time::sleep;

const HELLO: &str = "EHLO a\r\n";
/// Up to where a message may come.
const READY: &str = "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n";
const STORED: &str = "250 2.0.0";

/// Says `before`, then `STARTTLS`, and gives what `peer` is answered up to
/// where the handshake starts.
async fn ask_for_tls(peer: &mut DuplexStream, before: &str) -> String {
    let sent = format!("{before}STARTTLS\r\n");
    peer.write_all(sent.as_bytes()).await.expect("sent");
    let mut heard = String::new();
    let mut part = [0; 1 << 10];
    while !heard.contains("220 2.0.0 ") {
        let read = peer.read(&mut part).await.expect("read");
        assert!(read > 0, "closed: {heard}");
        heard += std::str::from_utf8(&part[..read]).expect("replies are text");
    }
    assert!(heard.ends_with("\r\n"), "{heard}");
    heard
}

/// Has a peer that says `before` in plaintext, then each of `records` over
/// TLS, and leaves. Gives what it heard over TLS.
async fn over_tls(stage: &Stage, before: &str, records: &[&[u8]]) -> Heard {
    let (mut peer, stream) = duplex(1 << 20);
    let talk = async {
        ask_for_tls(&mut peer, before).await;
        let connected = connect(&stage.certificate, peer).await;
        let mut peer = connected.expect("the handshake is made");
        for record in records {
            // The server may have closed.
            if peer.write_all(record).await.is_err() || peer.flush().await.is_err() {
                break;
            }
        }
        let _ = peer.shutdown().await;
        let mut heard = Vec::new();
        let _ = peer.read_to_end(&mut heard).await;
        heard
    };
    let ((), heard) = tokio::join!(stage.serve(stream, PEER), talk);
    stage.gather(heard)
}

async fn say_over_tls(stage: &Stage, before: &str, stream: &str) -> Heard {
    over_tls(stage, before, &[stream.as_bytes()]).await
}

/// Whether a reply to `EHLO` offers `STARTTLS`.
fn offers_tls(heard: &Heard) -> bool {
    heard.lines.iter().any(|line| line[4..] == *"STARTTLS")
}

fn events(stage: &Stage) -> Vec<Event> {
    std::mem::take(&mut *stage.site.events.lock().unwrap())
}

/// It is a fact about the peer, which the handshake does not change.
#[tokio::test]
async fn a_peer_that_talked_early_did_so_after_the_handshake_too() {
    let scratch = Scratch::open("tls-early").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let list = Service::CATALOG.iter().next().expect("one");
    stage.check_clients_with(|| ClientCheck::scripted(list, false, Duration::ZERO, false));
    stage.answer_with(|message| match message.session.talked_early {
        true => Outcome::Stored,
        false => Outcome::Temporary,
    });
    let whole = format!("{READY}DATA\r\na\r\n.\r\n");
    let heard = say_over_tls(&stage, HELLO, &whole).await;
    assert_eq!(heard.codes().last().map(|code| &**code), Some(STORED));
}

/// The address of the peer is the same: what the lists said of it stands, and no
/// peer has them asked twice with a handshake.
#[tokio::test]
async fn the_check_of_a_client_stands_after_the_handshake() {
    let scratch = Scratch::open("tls-check").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let list = Service::named("spamhaus-zen").expect("in the catalog");
    let whole = format!("{READY}DATA\r\na\r\n.\r\n");
    let codes = async |has_it| {
        stage.check_clients_with(move || ClientCheck::scripted(list, true, Duration::ZERO, has_it));
        let heard = say_over_tls(&stage, &format!("{READY}RSET\r\n"), &whole).await;
        let looked_up = std::mem::take(&mut *stage.site.looked_up.lock().unwrap());
        assert_eq!(looked_up, [Peer::direct(PEER)]);
        heard.codes()
    };
    assert_eq!(codes(false).await.last().map(|code| &**code), Some(STORED));
    // A list that has the client refuses it in both.
    let listed = codes(true).await;
    assert!(listed.iter().any(|code| code == "550 5.7.1"), "{listed:?}");
    assert!(!listed.iter().any(|code| code == STORED), "{listed:?}");
}

#[tokio::test]
async fn the_session_after_the_handshake_is_a_new_one() {
    let scratch = Scratch::open("tls-new").await;
    let stage = Stage::new(scratch.store.spool().clone());
    assert!(offers_tls(&stage.say(HELLO).await));
    // The peer was somebody else before, twice, and gave a transaction up.
    let before = format!("{READY}RSET\r\nEHLO b\r\n");
    let heard = say_over_tls(
        &stage,
        &before,
        "MAIL FROM:<>\r\nSTARTTLS\r\nEHLO a\r\nSTARTTLS\r\nRCPT TO:<user01@example.org>\r\n\
         MAIL FROM:<>\r\nRCPT TO:<user02@example.org>\r\nDATA\r\na\r\n.\r\nQUIT\r\n",
    )
    .await;
    // No greeting comes first.
    let expected = [
        "503 5.5.1",
        "503 5.5.1",
        "250",
        "503 5.5.1",
        "503 5.5.1",
        "250 2.1.0",
        "250 2.1.5",
        "354",
        STORED,
        "221 2.0.0",
    ];
    assert_eq!(heard.codes(), expected);
    assert!(!offers_tls(&heard));
    let offered = heard.lines.iter().filter(|line| line.starts_with("250-"));
    assert!(offered.count() > 5, "the rest is offered: {heard:?}");
    let [message] = heard.delivered.as_slice() else {
        panic!("{heard:?}");
    };
    assert_eq!(message.text, b"a\r\n");
    assert_eq!(message.envelope.only_account(), Some(account(2)));
    assert_eq!(heard.events, [Event::MessageStored]);
}

#[tokio::test]
async fn the_received_header_says_how_the_message_was_encrypted() {
    let scratch = Scratch::open("tls-received").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (hello, mail, transport) in [
        ("HELO", "", "SMTP"),
        ("EHLO", "", "ESMTPS"),
        ("EHLO", " SMTPUTF8", "UTF8SMTPS"),
    ] {
        let sent = format!(
            "{hello} a\r\nMAIL FROM:<>{mail}\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n"
        );
        let heard = say_over_tls(&stage, HELLO, &sent).await;
        // The first suite and group and the last version of the default policy.
        let by = format!(
            "by {MAIL_HOST} with {transport} id <id> tls TLS_AES_256_GCM_SHA384 \
             group X25519MLKEM768 (TLSv1.3);"
        );
        let expected = [
            format!("from a ([{PEER}])"),
            by,
            Rfc5322(support::NOW_UNIX_MS).to_string(),
        ];
        assert_eq!(heard.delivered[0].received, expected);
        assert_eq!(heard.delivered[0].tls_version, Some("TLSv1.3"));
    }
}

#[tokio::test]
async fn it_is_offered_while_there_is_a_certificate() {
    let scratch = Scratch::open("tls-offered").await;
    let mut stage = Stage::new(scratch.store.spool().clone());
    stage.certificates.replace([]);
    let message = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n";
    let heard = stage.say(&format!("{HELLO}STARTTLS\r\n{message}")).await;
    assert!(!offers_tls(&heard));
    let expected = [
        "220",
        "250",
        "454 4.7.0",
        "250 2.1.0",
        "250 2.1.5",
        "354",
        STORED,
    ];
    assert_eq!(heard.codes(), expected);
    let by = &heard.delivered[0].received[1];
    assert_eq!(by, &format!("by {MAIL_HOST} with ESMTP id <id>;"));

    // Of another host, it is not the one to show.
    let name = |text| DomainName::parse(text).expect("a domain name");
    let other = name("imap.example.org");
    let (issued, _) = certificate::issue(&other);
    stage.certificates.replace([(other, issued)]);
    assert!(!offers_tls(&stage.say(HELLO).await));

    // Asked at each `EHLO`, in the same session too.
    let mail_host = name(MAIL_HOST);
    let (issued, pem) = certificate::issue(&mail_host);
    stage.certificate = pem;
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        let mut heard = vec![0; 1 << 16];
        let mut answer = async |line: &str| {
            peer.write_all(line.as_bytes()).await.expect("sent");
            let mut told = String::new();
            while !told.contains("250 ") {
                let read = peer.read(&mut heard).await.expect("read");
                told += &String::from_utf8_lossy(&heard[..read]);
            }
            told
        };
        assert!(!answer(HELLO).await.contains("STARTTLS"));
        stage.certificates.replace([(mail_host, issued)]);
        assert!(answer(HELLO).await.contains("STARTTLS"));
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);

    // The certificate is over: it encrypts all the same.
    stage.clock.set(100_000_000_000_000);
    assert!(offers_tls(&stage.say(HELLO).await));
    let heard = say_over_tls(&stage, HELLO, &format!("{HELLO}{message}")).await;
    assert_eq!(heard.delivered.len(), 1);
}

#[tokio::test]
async fn starttls_out_of_place_is_refused_and_changes_nothing() {
    let scratch = Scratch::open("tls-order").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let rest = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n";
    for (before, line, after, code) in [
        ("", "STARTTLS", READY, "503 5.5.1"),
        ("HELO a\r\n", "STARTTLS", rest, "503 5.5.1"),
        (
            "EHLO a\r\nMAIL FROM:<>\r\n",
            "STARTTLS",
            "RCPT TO:<user01@example.org>\r\n",
            "503 5.5.1",
        ),
        (HELLO, "STARTTLS now", rest, "501 5.5.4"),
    ] {
        let after = after.trim_end_matches("DATA\r\n.\r\n");
        let stream = format!("{before}{line}\r\n{after}DATA\r\n.\r\n");
        let heard = stage.say(&stream).await;
        let codes = heard.codes();
        let at = 1 + before.lines().count();
        assert_eq!(codes[at], code, "{before}{line}");
        assert_eq!(codes.last().expect("a reply"), STORED, "{before}{line}");
        assert_eq!(heard.events, [Event::MessageStored]);
    }
}

/// Whoever writes on the connection in plaintext could have its commands run
/// as those of the peer.
#[tokio::test(start_paused = true)]
async fn nothing_sent_before_the_handshake_is_a_command_after_it() {
    let scratch = Scratch::open("tls-injected").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // There before the reply, in the same segment or not.
    let whole = format!("{HELLO}STARTTLS\r\n{READY}DATA\r\n.\r\n");
    let (first, second) = whole.split_at(HELLO.len() + "STARTTLS\r\n".len());
    for reads in [
        vec![whole.as_bytes()],
        vec![first.as_bytes(), second.as_bytes()],
    ] {
        let heard = stage.hear(&reads, true).await;
        assert_eq!(heard.codes(), ["220", "250", "554 5.5.1"]);
        assert_eq!(heard.events, [Event::BytesBeforeTls]);
        assert_eq!(heard.delivered, []);
    }

    // After the reply: they are no handshake, even before a good one.
    for handshakes in [false, true] {
        let (mut peer, stream) = duplex(1 << 16);
        let talk = async {
            ask_for_tls(&mut peer, HELLO).await;
            let injected = format!("{READY}DATA\r\n.\r\n");
            peer.write_all(injected.as_bytes()).await.expect("sent");
            if handshakes {
                let refused = connect(&stage.certificate, peer).await;
                assert!(refused.is_err(), "the bytes were left out");
                return;
            }
            let mut heard = Vec::new();
            let _ = peer.read_to_end(&mut heard).await;
            // An alert at most.
            let heard = String::from_utf8_lossy(&heard);
            assert!(!heard.contains("\r\n"), "{heard}");
        };
        tokio::join!(stage.serve(stream, PEER), talk);
        assert_eq!(events(&stage), [Event::HandshakeFailed]);
        assert!(stage.delivery.delivered.lock().unwrap().is_empty());
    }
}

/// The peer may write while a reply waits, up to `STARTTLS` and past it.
#[tokio::test(start_paused = true)]
async fn what_comes_during_a_wait_is_before_the_handshake_too() {
    let scratch = Scratch::open("tls-ahead").await;
    let stage = Stage::new(scratch.store.spool().clone());
    stage.use_up_guesses(PEER).await;
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        let unknown = "MAIL FROM:<>\r\nRCPT TO:<nobody@example.org>\r\n";
        let sent = format!("{HELLO}{unknown}RSET\r\nSTARTTLS\r\n");
        peer.write_all(sent.as_bytes()).await.expect("sent");
        sleep(Duration::from_secs(1)).await;
        peer.write_all(READY.as_bytes()).await.expect("sent");
        let mut heard = Vec::new();
        peer.read_to_end(&mut heard).await.expect("read");
        heard
    };
    let ((), heard) = tokio::join!(stage.serve(stream, PEER), talk);
    let heard = stage.gather(heard);
    let expected = ["550 5.1.1", "250 2.2.0", "554 5.5.1"];
    assert_eq!(heard.codes()[3..], expected);
    assert_eq!(heard.events.last(), Some(&Event::BytesBeforeTls));
}

/// On a socket, bytes may be there that the server does not see yet when it
/// answers `STARTTLS`. Which of the two ways it refuses them is not
/// guaranteed; that none of them runs is.
#[tokio::test]
async fn nothing_sent_before_the_handshake_runs_on_a_socket_either() {
    let scratch = Scratch::open("tls-socket").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
    let listener = listener.expect("a socket");
    let address = listener.local_addr().expect("an address");
    let starts = format!("{HELLO}STARTTLS\r\n");
    let injected = format!("{READY}DATA\r\na\r\n.\r\n");
    let whole = format!("{starts}{injected}");
    let moment = Duration::from_millis(20);
    for (first, pause, second) in [
        (&*whole, None, ""),
        (&*starts, None, &*injected),
        (&*starts, Some(moment), &*injected),
    ] {
        for _ in 0..10 {
            let talk = async {
                let peer = TcpSocket::new_v4()
                    .expect("a socket")
                    .connect(address)
                    .await;
                let mut peer = peer.expect("connected");
                peer.set_nodelay(true).expect("set");
                peer.write_all(first.as_bytes()).await.expect("sent");
                if let Some(pause) = pause {
                    sleep(pause).await;
                }
                // The server may have closed.
                let _ = peer.write_all(second.as_bytes()).await;
                let mut heard = Vec::new();
                let _ = peer.read_to_end(&mut heard).await;
                String::from_utf8_lossy(&heard).into_owned()
            };
            let session = async {
                let (stream, _) = listener.accept().await.expect("connected");
                stage.serve(stream, PEER).await;
            };
            let ((), heard) = tokio::join!(session, talk);
            // An alert may follow.
            let replies: Vec<_> = heard.split_inclusive("\r\n").collect();
            let replies = replies.iter().filter(|line| line.ends_with("\r\n"));
            let codes: Vec<_> = replies.filter(|line| &line[3..4] == " ").collect();
            assert_eq!(codes.len(), 3, "{heard}");
            let [event] = events(&stage)[..] else {
                panic!("one event: {heard}");
            };
            let last = match event {
                Event::BytesBeforeTls => "554 5.5.1 ",
                Event::HandshakeFailed => "220 2.0.0 ",
                other => panic!("{other:?}: {heard}"),
            };
            assert!(codes[2].starts_with(last), "{event:?}: {heard}");
            if second.is_empty() {
                // In one segment they are always seen.
                assert_eq!(event, Event::BytesBeforeTls);
            }
            assert!(stage.delivery.delivered.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn a_handshake_that_fails_ends_the_connection() {
    let scratch = Scratch::open("tls-failed").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // The peer leaves, before it is answered and after.
    let heard = stage.say(&format!("{HELLO}STARTTLS\r\n")).await;
    assert_eq!(heard.codes().last().expect("a reply"), "250");
    assert_eq!(heard.events, []);
    let (lines, _guards) = Lines::capture();
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        ask_for_tls(&mut peer, HELLO).await;
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);
    assert_eq!(events(&stage), [Event::HandshakeFailed]);
    // Nor is what a peer sends in place of a handshake worth a line.
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        ask_for_tls(&mut peer, HELLO).await;
        peer.write_all(b"QUIT\r\n").await.expect("sent");
        let _ = peer.read_to_end(&mut Vec::new()).await;
    };
    tokio::join!(stage.serve(stream, PEER), talk);
    assert_eq!(events(&stage), [Event::HandshakeFailed]);
    assert_eq!(lines.take(), "");

    // The certificate went since `EHLO`.
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        ask_for_tls(&mut peer, HELLO).await;
        stage.certificates.replace([]);
        connect(&stage.certificate, peer).await.map(|_| ())
    };
    let ((), connected) = tokio::join!(stage.serve(stream, PEER), talk);
    connected.expect_err("no certificate");
    assert_eq!(events(&stage), [Event::HandshakeFailed]);
    assert_is_error(&lines.take(), "no certificate for its mail host");

    // The settings are none.
    let mut stage = Stage::new(scratch.store.spool().clone());
    let policy = || PolicyText {
        groups: "none".to_owned(),
        ..PolicyText::default()
    };
    use_policy(&mut stage, Arc::new(policy));
    // Every one is counted, and one in a while logged: whoever connects again
    // and again does not fill the log.
    for elapsed in [Duration::ZERO, TLS_FAULT_LOG_INTERVAL] {
        stage.clock.elapse(elapsed);
        for _ in 0..3 {
            let (mut peer, stream) = duplex(1 << 16);
            let talk = async {
                ask_for_tls(&mut peer, HELLO).await;
                connect(&stage.certificate, peer).await.map(|_| ())
            };
            let ((), connected) = tokio::join!(stage.serve(stream, PEER), talk);
            connected.expect_err("no policy");
            assert_eq!(events(&stage), [Event::HandshakeFailed]);
        }
        assert_is_error(&lines.take(), "handshake");
    }
}

/// One line, of what the server has to mend, which holds `what` and names
/// nobody.
#[track_caller]
fn assert_is_error(logged: &str, what: &str) {
    assert_eq!(logged.lines().count(), 1, "{logged}");
    assert!(
        logged.contains("ERROR") && logged.contains(what),
        "{logged}"
    );
    assert!(!logged.contains("192.0.2") && !logged.contains("pseudonym"));
}

/// Has the handshakes of `stage` follow `policy`.
fn use_policy(stage: &mut Stage, policy: PolicySource) {
    stage.server = Arc::new(Server {
        site: stage.site.clone(),
        delivery: stage.delivery.clone(),
        bounces: stage.bounces.clone(),
        unsubscribes: stage.unsubscribes.clone(),
        spool: stage.server.spool.clone(),
        clock: stage.clock.clone(),
        tls: Arc::new(ServerTls::new(
            policy,
            stage.clock.clone(),
            stage.certificates.clone(),
        )),
        guesses: Arc::new(Guesses::new(stage.clock.clone())),
        open: OpenSessions::default(),
    });
}

/// The time the session takes of a peer that does what `talk` does.
async fn time_of(stage: &Stage, talk: impl AsyncFnOnce(DuplexStream)) -> Duration {
    let (peer, stream) = duplex(1 << 16);
    let session = async { tokio::join!(stage.serve(stream, PEER), talk(peer)) };
    timed(stage, session).await.1
}

#[tokio::test(start_paused = true)]
async fn a_handshake_has_its_time_and_is_dropped_at_a_stop() {
    const SLACK: Duration = Duration::from_secs(2);
    let scratch = Scratch::open("tls-time").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let given = time_of(&stage, async |mut peer| {
        ask_for_tls(&mut peer, HELLO).await;
        // It says nothing, and is told nothing more.
        let mut heard = Vec::new();
        let _ = peer.read_to_end(&mut heard).await;
        assert_eq!(heard, b"");
    })
    .await;
    assert!(given.abs_diff(TLS_HANDSHAKE_TIMEOUT) <= SLACK, "{given:?}");
    assert_eq!(events(&stage), [Event::TimedOut]);

    // No more than what is left to the session.
    let given = time_of(&stage, async |mut peer| {
        let mut left = SMTP_SESSION_TIMEOUT - TLS_HANDSHAKE_TIMEOUT / 2;
        while left > Duration::ZERO {
            peer.write_all(b"NOOP\r\n").await.expect("sent");
            let pause = left.min(SMTP_COMMAND_TIMEOUT / 2);
            sleep(pause).await;
            left -= pause;
        }
        ask_for_tls(&mut peer, HELLO).await;
        let _ = peer.read_to_end(&mut Vec::new()).await;
    })
    .await;
    assert!(given.abs_diff(SMTP_SESSION_TIMEOUT) <= SLACK, "{given:?}");
    assert_eq!(events(&stage), [Event::TimedOut]);

    let told = TLS_HANDSHAKE_TIMEOUT / 2;
    let given = time_of(&stage, async |mut peer| {
        ask_for_tls(&mut peer, HELLO).await;
        sleep(told).await;
        stage.goodbye.cancel();
        let mut heard = Vec::new();
        let _ = peer.read_to_end(&mut heard).await;
        assert_eq!(heard, b"");
    })
    .await;
    assert!(given.abs_diff(told) <= SLACK, "{given:?}");
    assert_eq!(events(&stage), []);
}

/// The message under way is stored first.
#[tokio::test(start_paused = true)]
async fn a_server_that_stops_ends_an_encrypted_session() {
    const TOLD: Duration = Duration::from_secs(5);
    let scratch = Scratch::open("tls-stop").await;
    for (begun, last, rest, codes) in [
        (HELLO, "250 ", "", &["421 4.3.2"][..]),
        (
            &format!("{READY}DATA\r\na"),
            "354 ",
            "b\r\n.\r\nMAIL FROM:<>\r\n",
            &[STORED, "421 4.3.2"],
        ),
    ] {
        let stage = Stage::new(scratch.store.spool().clone());
        let session = time_of(&stage, async |mut peer| {
            ask_for_tls(&mut peer, HELLO).await;
            let connected = connect(&stage.certificate, peer).await;
            let mut peer = connected.expect("the handshake is made");
            peer.write_all(begun.as_bytes()).await.expect("sent");
            peer.flush().await.expect("sent");
            let mut heard = String::new();
            let mut part = [0; 1 << 10];
            while !heard.contains(last) {
                let read = peer.read(&mut part).await.expect("read");
                heard += std::str::from_utf8(&part[..read]).expect("text");
            }
            sleep(TOLD).await;
            stage.goodbye.cancel();
            sleep(Duration::from_secs(1)).await;
            // It may be closed already.
            let _ = peer.write_all(rest.as_bytes()).await;
            let _ = peer.flush().await;
            let mut heard = String::new();
            peer.read_to_string(&mut heard).await.expect("told");
            let heard: Vec<_> = heard.lines().map(|line| &line[..9]).collect();
            assert_eq!(heard, codes);
        });
        // Without the stop it goes on for longer than anybody waits here.
        let given = tokio::time::timeout(SMTP_COMMAND_TIMEOUT / 2, session).await;
        let given = given.expect("told to stop");
        let most = TOLD + Duration::from_secs(1) + SMTP_LINGER + Duration::from_secs(2);
        assert!(given <= most, "{given:?}");
        let stored = stage.delivery.delivered.lock().unwrap().len();
        assert_eq!(stored, codes.len() - 1);
    }
}

/// The last word goes over TLS too, or the peer could not read it.
#[tokio::test(start_paused = true)]
async fn an_encrypted_session_that_is_cut_tells_its_peer() {
    const PATIENCE: Duration = Duration::from_secs(20);
    let scratch = Scratch::open("tls-cut").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let given = time_of(&stage, async |mut peer| {
        ask_for_tls(&mut peer, HELLO).await;
        let connected = connect(&stage.certificate, peer).await;
        let mut peer = connected.expect("the handshake is made");
        let begun = format!("{READY}DATA\r\na");
        peer.write_all(begun.as_bytes()).await.expect("sent");
        peer.flush().await.expect("sent");
        let mut heard = String::new();
        let mut part = [0; 1 << 10];
        while !heard.contains("354 ") {
            let read = peer.read(&mut part).await.expect("read");
            heard += std::str::from_utf8(&part[..read]).expect("text");
        }
        stage.goodbye.cancel();
        sleep(PATIENCE).await;
        stage.cut.cancel();
        let mut heard = String::new();
        peer.read_to_string(&mut heard).await.expect("told");
        assert!(heard.starts_with("421 4.3.2 "), "{heard}");
    })
    .await;
    assert_eq!(given, PATIENCE);
    assert_eq!(stage.delivery.delivered.lock().unwrap().len(), 0);
}

/// `STARTTLS` is no way to have a limit forgotten.
#[tokio::test]
async fn what_limits_the_peer_goes_on_after_the_handshake() {
    let scratch = Scratch::open("tls-limits").await;
    let stage = Stage::new(scratch.store.spool().clone());

    // `EHLO` and `STARTTLS` count too.
    let idle = "NOOP\r\n".repeat(SMTP_IDLE_COMMANDS_MAX - 3);
    let heard = say_over_tls(&stage, &format!("{HELLO}{idle}"), "NOOP\r\nNOOP\r\n").await;
    assert_eq!(heard.codes(), ["250 2.0.0", "421 4.7.0"]);
    assert_eq!(heard.events, [Event::TooManyCommands]);

    let refused = "RCPT TO:<user01@example.net>\r\n";
    let many = refused.repeat(SMTP_RECIPIENTS_REFUSED_MAX);
    let before = format!("{HELLO}MAIL FROM:<>\r\n{many}RSET\r\n");
    let after = format!("{HELLO}MAIL FROM:<>\r\n{refused}");
    let heard = say_over_tls(&stage, &before, &after).await;
    assert_eq!(heard.codes(), ["250", "250 2.1.0", "421 4.7.0"]);
    assert_eq!(heard.events.last(), Some(&Event::TooManyRefusedRecipients));

    let unwanted = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;
    let before = format!("{HELLO}BDAT 1\r\na");
    let heard = say_over_tls(&stage, &before, &format!("BDAT {unwanted}\r\n")).await;
    assert_eq!(heard.codes(), ["503 5.5.1"]);
    assert_eq!(heard.events, [Event::TooManyBytes]);
}

#[tokio::test(start_paused = true)]
async fn the_time_of_the_session_goes_on_after_the_handshake() {
    let scratch = Scratch::open("tls-deadline").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let pause = SMTP_COMMAND_TIMEOUT / 2;
    let given = time_of(&stage, async |mut peer| {
        for _ in 0..10 {
            peer.write_all(b"NOOP\r\n").await.expect("sent");
            sleep(pause).await;
        }
        ask_for_tls(&mut peer, HELLO).await;
        let connected = connect(&stage.certificate, peer).await;
        let (mut heard, mut said) = tokio::io::split(connected.expect("the handshake is made"));
        let talk = async {
            while said.write_all(b"NOOP\r\n").await.is_ok() && said.flush().await.is_ok() {
                sleep(pause).await;
            }
        };
        let listen = async {
            let mut replies = String::new();
            heard.read_to_string(&mut replies).await.expect("read");
            assert!(replies.ends_with("in time\r\n"), "{replies}");
        };
        tokio::select! {
            () = talk => panic!("the session was dropped without a word"),
            () = listen => {}
        }
    })
    .await;
    let slack = Duration::from_secs(5);
    assert!(given.abs_diff(SMTP_SESSION_TIMEOUT) <= slack, "{given:?}");
    assert_eq!(events(&stage), [Event::TimedOut]);
}

/// Each record is a read of its own at most.
#[tokio::test]
async fn the_replies_over_tls_do_not_depend_on_how_the_stream_is_cut() {
    let scratch = Scratch::open("tls-cuts").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (name, stream) in DIALOGUES {
        let by_byte: Vec<_> = stream.as_bytes().chunks(1).collect();
        let whole = say_over_tls(&stage, HELLO, stream).await;
        assert!(!whole.lines.is_empty(), "{name}");
        assert_eq!(over_tls(&stage, HELLO, &by_byte).await, whole, "{name}");
    }
}

/// A fault in the handshake, and one in the session after it.
#[tokio::test]
async fn a_panic_ends_the_session_alone_under_tls_too() {
    let scratch = Scratch::open("tls-panic").await;
    let mut stage = Stage::new(scratch.store.spool().clone());
    stage.resolve_with(|_, _| panic!("a fault of the directory"));
    let heard = say_over_tls(&stage, HELLO, READY).await;
    assert_eq!(heard.codes(), ["250", "250 2.1.0", "421 4.3.0"]);
    assert_eq!(heard.events, [Event::SessionPanicked]);

    use_policy(&mut stage, Arc::new(|| panic!("a fault of the settings")));
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        ask_for_tls(&mut peer, HELLO).await;
        connect(&stage.certificate, peer).await.map(|_| ())
    };
    let ((), connected) = tokio::join!(stage.serve(stream, PEER), talk);
    connected.expect_err("no server");
    assert_eq!(events(&stage), [Event::SessionPanicked]);
}

/// The end of a session is told, so that the peer can tell it from a cut.
#[tokio::test]
async fn the_server_closes_the_tls_session_with_the_connection() {
    let scratch = Scratch::open("tls-close").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (last, code) in [("QUIT\r\n", "221 "), ("NOOP\n", "500 ")] {
        let (mut peer, stream) = duplex(1 << 16);
        let talk = async {
            ask_for_tls(&mut peer, HELLO).await;
            let connected = connect(&stage.certificate, peer).await;
            let mut peer = connected.expect("the handshake is made");
            peer.write_all(last.as_bytes()).await.expect("sent");
            peer.flush().await.expect("sent");
            let mut heard = String::new();
            peer.read_to_string(&mut heard).await.expect("told");
            assert!(heard.starts_with(code), "{heard}");
        };
        tokio::join!(stage.serve(stream, PEER), talk);
    }
}

#[tokio::test]
async fn no_smuggled_message_is_stored() {
    let scratch = Scratch::open("smuggling").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for end in SMUGGLING {
        let text = smuggled(end, "user02@example.org");
        for sent in [
            format!("{READY}DATA\r\n{text}"),
            format!("{READY}BDAT {} LAST\r\n{text}", text.len()),
            format!("{READY}BDAT {}\r\n{text}BDAT 0 LAST\r\n", text.len()),
        ] {
            let plain = stage.say(&sent).await;
            let encrypted = say_over_tls(&stage, HELLO, &sent).await;
            // The greeting comes in plaintext.
            assert_eq!(plain.codes()[1..], encrypted.codes(), "{sent:?}");
            for heard in [plain, encrypted] {
                assert_eq!(
                    heard.codes().last().expect("a reply"),
                    "554 5.6.0",
                    "{sent:?}"
                );
                assert_eq!(heard.delivered, [], "{sent:?}");
                let expected = [Event::MessageRefused, Event::InvalidFraming];
                assert_eq!(heard.events, expected, "{sent:?}");
            }
        }
    }

    // A NUL is a byte of the text for this server: the message goes on, and
    // is one.
    let text = smuggled("\r\n\0.\r\n", "user02@example.org");
    let (first, _) = text.rsplit_once(".\r\n").expect("an end");
    let sent = format!("{READY}DATA\r\n{text}");
    for heard in [
        stage.say(&sent).await,
        say_over_tls(&stage, HELLO, &sent).await,
    ] {
        let [message] = heard.delivered.as_slice() else {
            panic!("{heard:?}");
        };
        assert_eq!(message.text, first.as_bytes());
        assert_eq!(message.envelope.only_account(), Some(account(1)));
    }
}

/// What a relay said of its client before the handshake may come from
/// somebody else on the wire.
#[tokio::test]
async fn a_relay_says_again_after_the_handshake_whom_it_speaks_for() {
    let scratch = Scratch::open("tls-relay").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let message = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n";
    let client = "ADDR=198.51.100.7 HELO=client.example\r\n";
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        let before = format!("{HELLO}XCLIENT {client}{HELLO}XFORWARD {client}");
        ask_for_tls(&mut peer, &before).await;
        let connected = connect(&stage.certificate, peer).await;
        let mut peer = connected.expect("the handshake is made");
        let after = format!("{HELLO}{message}XCLIENT {client}STARTTLS\r\n{HELLO}{message}QUIT\r\n");
        peer.write_all(after.as_bytes()).await.expect("sent");
        peer.flush().await.expect("sent");
        let mut heard = Vec::new();
        peer.read_to_end(&mut heard).await.expect("read");
        heard
    };
    let ((), heard) = tokio::join!(stage.serve(stream, RELAY), talk);
    let heard = stage.gather(heard);
    // The TLS session is still there after `XCLIENT`.
    assert!(!offers_tls(&heard));
    let relay = stage.relays.peer(RELAY);
    let [first, second] = heard.delivered.as_slice() else {
        panic!("{heard:?}");
    };
    assert_eq!(first.envelope.peer, relay);
    assert_ne!(second.envelope.peer, relay);
    for message in [first, second] {
        assert!(message.received[1].contains(" with ESMTPS id "));
    }
}
