//! The time a session gives its peer, and how it ends with the server.

#![forbid(unsafe_code)]

mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::future::{pending, poll_fn, ready};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use mail_store::{MailStore, account};
use support::{
    HAS_NO_PSEUDONYM, LIMITED, NEVER, Over, PANICS, PASSWORD, SIGNED_IN, SLOW, SLOW_SIGN_IN,
    Script, Stage, TAKEN_BACK, UNKNOWN_FOR_NOW,
};
use tabellarius_imap::{Event, serve, serve_plaintext};
use tabellarius_types::limits::{
    DRAIN_LINGER, IMAP_APPEND_SILENCE_MAX, IMAP_APPENDS_PER_ACCOUNT_MAX, IMAP_COMMAND_TIMEOUT,
    IMAP_IDLE_TIMEOUT, IMAP_LINGER, IMAP_LIST_PATTERNS_MAX, IMAP_LONG_COMMAND_TIMEOUT,
    IMAP_LONG_COMMANDS_MAX, IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX, IMAP_SEARCH_DEPTH_MAX,
    IMAP_SESSIONS_PER_ACCOUNT_MAX, IMAP_SIGN_IN_TIMEOUT, IMAP_STRANGER_COMMAND_MAX_BYTES,
    SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const SOON: Duration = Duration::from_secs(1);

/// The time of the tests.
fn now() -> Instant {
    sleep(Duration::ZERO).deadline()
}

fn sign_in() -> String {
    format!("s LOGIN 7 \"{PASSWORD}\"\r\n")
}

/// A peer of `stage` over TLS, whose place among those that did not sign in
/// is `stranger`.
fn connect(stage: &Stage, stranger: impl Send + 'static) -> (DuplexStream, JoinHandle<()>) {
    let (near, far) = duplex(1 << 10);
    let (server, visit) = (stage.server.clone(), stage.visit(stranger));
    let accounts = stage.accounts.clone();
    let session = tokio::spawn(async move { serve(far, visit, &server, &*accounts).await });
    (near, session)
}

/// Reads `peer` up to a line that ends with `last`.
async fn read_until(peer: &mut DuplexStream, last: &str) -> String {
    let mut heard = Vec::new();
    while !heard.ends_with(format!("{last}\r\n").as_bytes()) {
        heard.push(peer.read_u8().await.expect("more of the answer"));
    }
    String::from_utf8(heard).expect("text")
}

async fn assert_lasts(session: impl Future<Output = ()>, expected: Duration) {
    let start = now();
    session.await;
    let lasted = start.elapsed();
    let is_near = lasted >= expected && lasted < expected + IMAP_LINGER + SOON;
    assert!(is_near, "{lasted:?} instead of {expected:?}");
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_sign_in_has_three_minutes_whatever_it_sends() {
    let stage = Stage::default();
    for (over, sent) in [
        (Over::Plaintext, ""),
        (Over::Tls, "a NO"),
        (Over::Tls, "a AUTHENTICATE PLAIN\r\n"),
        (Over::Tls, &format!("a LOGIN {NEVER} x\r\n")),
    ] {
        let session = async {
            let heard = stage.hear(over, &[sent.as_bytes()], true).await;
            assert_eq!(heard.lines.last().unwrap(), "* BYE Too late", "{sent}");
            assert_eq!(heard.events, [Event::TimedOut], "{sent}");
        };
        assert_lasts(session, IMAP_SIGN_IN_TIMEOUT).await;
    }

    let (mut peer, session) = connect(&stage, ());
    let talk = async {
        while peer.write_all(b"a NOOP\r\n").await.is_ok() {
            // Until nothing more comes.
            if !matches!(peer.read(&mut [0; 1 << 10]).await, Ok(1..)) {
                break;
            }
            sleep(SOON).await;
        }
    };
    let both = async {
        tokio::select! {
            ended = session => ended.expect("no panic"),
            () = async { talk.await; std::future::pending().await } => {}
        }
    };
    assert_lasts(both, IMAP_SIGN_IN_TIMEOUT).await;
}

/// The handshake is made on the time of the peer.
#[tokio::test(start_paused = true)]
async fn the_time_to_sign_in_runs_from_the_connection_on() {
    let stage = Stage::default();
    let session = async {
        let script = Script::new(&[b"a STARTTLS\r\n"], true);
        let writes = script.writes.clone();
        let given = serve_plaintext(script, stage.visit(()), &stage.server).await;
        let (script, visit) = given.expect("given back");
        sleep(IMAP_SIGN_IN_TIMEOUT / 2).await;
        serve(script, visit, &stage.server, &*stage.accounts).await;
        let heard = stage.gather(&writes.lock().unwrap().concat(), false);
        let expected = ["a OK Begin the handshake", "* BYE Too late"];
        assert_eq!(heard.lines[1..], expected, "greeted once");
    };
    assert_lasts(session, IMAP_SIGN_IN_TIMEOUT).await;
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_signed_in_may_wait_half_an_hour_and_not_within_a_command() {
    let stage = Stage::default();
    for (then, expected) in [
        ("", IMAP_IDLE_TIMEOUT),
        ("a NO", IMAP_COMMAND_TIMEOUT),
        ("a ID ({9}\r\n", IMAP_COMMAND_TIMEOUT),
    ] {
        let session = async {
            let sent = sign_in() + then;
            let heard = stage.hear(Over::Tls, &[sent.as_bytes()], true).await;
            assert_eq!(heard.lines.last().unwrap(), "* BYE Too late");
            assert_eq!(heard.events, [Event::TimedOut]);
        };
        assert_lasts(session, expected).await;
    }

    // Each byte of a command does not give it more time.
    let (mut peer, session) = connect(&stage, ());
    peer.write_all(sign_in().as_bytes()).await.expect("sent");
    read_until(&mut peer, "Signed in").await;
    let trickle = async {
        peer.write_all(b"a X").await.expect("sent");
        loop {
            sleep(Duration::from_secs(60)).await;
            let _ = peer.write_all(b" ").await;
        }
    };
    let both = async {
        tokio::select! {
            ended = session => ended.expect("no panic"),
            () = trickle => {}
        }
    };
    assert_lasts(both, IMAP_COMMAND_TIMEOUT).await;
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_reads_nothing_loses_its_session() {
    let stage = Stage::default();
    let (mut peer, session) = connect(&stage, ());
    let flood = async { while peer.write_all(b"a CAPABILITY\r\n").await.is_ok() {} };
    let both = async { drop(tokio::join!(session, flood)) };
    assert_lasts(both, IMAP_SIGN_IN_TIMEOUT).await;
    assert_eq!(*stage.site.events.lock().unwrap(), [Event::TimedOut]);
}

/// Sets its flag when it is dropped.
struct Stranger(Arc<AtomicBool>);

impl Drop for Stranger {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_leaves_the_place_of_strangers_when_it_signs_in() {
    let stage = Stage::default();
    let has_left = Arc::new(AtomicBool::new(false));
    let (mut peer, _session) = connect(&stage, Stranger(has_left.clone()));
    peer.write_all(b"a LOGIN 7 x\r\n").await.expect("sent");
    read_until(&mut peer, "Sign-in failed").await;
    assert!(!has_left.load(Ordering::Relaxed));
    peer.write_all(sign_in().as_bytes()).await.expect("sent");
    read_until(&mut peer, "Signed in").await;
    assert!(has_left.load(Ordering::Relaxed));
}

#[tokio::test(start_paused = true)]
async fn a_peer_is_told_at_once_when_the_server_stops() {
    for sent in ["", "a NO", "a LOGIN {3}\r\n", "a AUTHENTICATE PLAIN\r\n"] {
        for is_signed_in in [false, true] {
            let stage = Stage::default();
            let (mut peer, session) = connect(&stage, ());
            read_until(&mut peer, "ready").await;
            if is_signed_in {
                peer.write_all(sign_in().as_bytes()).await.expect("sent");
                read_until(&mut peer, "Signed in").await;
            }
            peer.write_all(sent.as_bytes()).await.expect("sent");
            sleep(SOON).await;
            stage.goodbye.cancel();
            let start = now();
            read_until(&mut peer, "* BYE The server is stopping").await;
            assert_eq!(start.elapsed(), Duration::ZERO, "{sent}");
            drop(peer);
            session.await.expect("no panic");
        }
    }
}

/// A phone that lost its network does not, and the store waits for the last
/// session.
#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_close_holds_up_a_stop_for_a_moment_only() {
    for is_told_before in [false, true] {
        let stage = Stage::default();
        let (mut peer, session) = connect(&stage, ());
        read_until(&mut peer, "ready").await;
        if is_told_before {
            // The server closes, and waits for the peer to.
            peer.write_all(&[b'a'; 1 << 16]).await.expect("sent");
            read_until(&mut peer, "* BYE Command too long").await;
        }
        stage.goodbye.cancel();
        let start = now();
        session.await.expect("no panic");
        assert_eq!(start.elapsed(), DRAIN_LINGER, "{is_told_before}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_under_way_is_answered_before_the_end_unless_it_is_cut() {
    let sent = format!("a LOGIN {SLOW} \"{PASSWORD}\"\r\nb NOOP\r\n");
    let signed_in = format!("a OK [{SIGNED_IN}] Signed in");
    for (is_cut, expected) in [(false, &[signed_in.as_str()][..]), (true, &[])] {
        let stage = Stage::default();
        let stop = async {
            sleep(SOON).await;
            stage.goodbye.cancel();
            sleep(SOON).await;
            if is_cut {
                stage.cut.cancel();
            }
        };
        let hear = async {
            let start = now();
            let heard = stage.hear(Over::Tls, &[sent.as_bytes()], true).await;
            (heard, start.elapsed())
        };
        let ((heard, lasted), ()) = tokio::join!(hear, stop);
        let bye = "* BYE The server is stopping";
        assert_eq!(heard.lines[1..], [expected, &[bye]].concat());
        assert_eq!(heard.events, []);
        let most = if is_cut {
            2 * SOON
        } else {
            SLOW_SIGN_IN + IMAP_LINGER
        };
        assert!(lasted <= most, "{lasted:?}");
    }
}

const SIGNED_OUT: &str = "* BYE This sign-in was taken back";

fn take_back(stage: &Stage, at: usize) {
    stage.accounts.grants.lock().unwrap()[at].cancel();
}

/// Wherever it is in a command, and another session of its account goes on.
#[tokio::test(start_paused = true)]
async fn a_session_ends_at_once_when_its_sign_in_is_taken_back() {
    let (long, _) = long_command();
    for sent in [
        "",
        "a NO",
        "a LOGIN {3}\r\n",
        "a ID ({9}\r\n",
        "a ID ({9+}\r\nxx",
        &long,
    ] {
        let stage = Stage::default();
        let (mut peer, session) = say(&stage, 7, sent).await;
        let (mut other, _other_session) = say(&stage, 7, "").await;
        sleep(SOON).await;
        let start = now();
        take_back(&stage, 0);
        read_until(&mut peer, SIGNED_OUT).await;
        assert_eq!(start.elapsed(), Duration::ZERO, "{sent}");
        // What is sent from now on is read by nobody.
        let _ = peer.write_all(b"\r\nb NOOP\r\n").await;
        let mut heard = Vec::new();
        peer.read_to_end(&mut heard).await.expect("closed");
        assert_eq!(heard, b"", "{sent}");
        drop(peer);
        session.await.expect("no panic");
        assert_eq!(*stage.site.events.lock().unwrap(), [Event::SignedOut]);
        other.write_all(b"a NOOP\r\n").await.expect("sent");
        read_until(&mut other, "a OK Done").await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_long_command_that_waits_for_its_room_does_not_outlive_its_sign_in() {
    let stage = Stage::default();
    let open = take_every_place(&stage).await;
    let (mut last, _session) = say(&stage, ANOTHER, &long_command().0).await;
    let start = now();
    take_back(&stage, open.len());
    read_until(&mut last, SIGNED_OUT).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// They are there before the end of the sign-in is.
#[tokio::test(start_paused = true)]
async fn the_commands_sent_ahead_do_not_start_once_the_sign_in_is_taken_back() {
    let stage = Stage::default();
    let sent = format!("s LOGIN {TAKEN_BACK} \"{PASSWORD}\"\r\na NOOP\r\nb NOOP\r\n");
    let heard = stage.hear(Over::Tls, &[sent.as_bytes()], true).await;
    assert!(heard.lines[1].starts_with("s OK "), "{:?}", heard.lines);
    assert_eq!(heard.lines[2..], [SIGNED_OUT]);
    assert_eq!(heard.events, [Event::SignedOut]);
}

/// The answer it does not read would hold the session for minutes.
#[tokio::test(start_paused = true)]
async fn a_peer_that_reads_nothing_does_not_put_off_the_end_of_its_sign_in() {
    let stage = Stage::default();
    let (mut peer, session) = say(&stage, 7, "").await;
    let ended = async {
        // Its answers fill the stream meanwhile.
        sleep(SOON).await;
        take_back(&stage, 0);
        assert_lasts(async { session.await.expect("no panic") }, IMAP_LINGER).await;
    };
    let flood = async {
        while peer.write_all(b"a CAPABILITY\r\n").await.is_ok() {}
        pending().await
    };
    tokio::select! {
        () = ended => {}
        () = flood => {}
    }
    assert_eq!(*stage.site.events.lock().unwrap(), [Event::SignedOut]);
}

/// The start of a command longer than a stranger may send, enough to need a
/// place, and what it lacks.
fn long_command() -> (String, String) {
    let size = IMAP_STRANGER_COMMAND_MAX_BYTES;
    let start = format!("a ID ({{{size}+}}\r\n");
    (start, "x".repeat(size) + " NIL)\r\n")
}

/// A session of `account` that sent `sent` once it signed in.
async fn say(stage: &Stage, account: usize, sent: &str) -> (DuplexStream, JoinHandle<()>) {
    let (mut peer, session) = connect(stage, ());
    let sign_in = format!("s LOGIN {account} \"{PASSWORD}\"\r\n");
    peer.write_all(sign_in.as_bytes()).await.expect("sent");
    read_until(&mut peer, "Signed in").await;
    peer.write_all(sent.as_bytes()).await.expect("sent");
    // The server reads it before another session says anything.
    sleep(Duration::from_millis(1)).await;
    (peer, session)
}

/// Sessions that take every place of the long commands, for as few accounts
/// as can, which are numbered from 1 on.
async fn take_every_place(stage: &Stage) -> Vec<(DuplexStream, JoinHandle<()>)> {
    let (start, _) = long_command();
    let mut open = Vec::new();
    for at in 0..IMAP_LONG_COMMANDS_MAX {
        let account = 1 + at / IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX;
        open.push(say(stage, account, &start).await);
    }
    open
}

/// An account none of those has.
const ANOTHER: usize = 1 + IMAP_LONG_COMMANDS_MAX;

/// The commands past the places of the long ones wait, and nothing else
/// does: not the answers to the commands before, nor the refusal of a literal
/// nobody takes. A session that ends gives its place back.
#[tokio::test(start_paused = true)]
async fn long_commands_wait_for_their_room() {
    let stage = Stage::default();
    let mut open = take_every_place(&stage).await;
    let (start, rest) = long_command();
    let (mut last, _session) = say(&stage, ANOTHER, &format!("b NOOP\r\n{start}")).await;
    let before = read_until(&mut last, "b OK Done");
    timeout(SOON, before).await.expect("it does not wait");
    let refused = format!("c X {{{IMAP_STRANGER_COMMAND_MAX_BYTES}}}\r\n");
    let (mut refused, _session) = say(&stage, ANOTHER, &refused).await;
    let refusal = read_until(&mut refused, "c BAD No literal is taken here");
    timeout(SOON, refusal).await.expect("it does not wait");

    let answered = async {
        last.write_all(rest.as_bytes()).await.expect("sent");
        read_until(&mut last, "a OK Done").await;
    };
    let mut answered = std::pin::pin!(answered);
    assert!(
        timeout(SOON, &mut answered).await.is_err(),
        "it has to wait"
    );
    drop(open.pop());
    timeout(SOON, answered).await.expect("there is room");
}

/// With every session it may have, it leaves the others their places.
#[tokio::test(start_paused = true)]
async fn an_account_has_few_of_the_places_of_long_commands() {
    let stage = Stage::default();
    let (start, rest) = long_command();
    let mut open = Vec::new();
    for _ in 0..IMAP_SESSIONS_PER_ACCOUNT_MAX {
        open.push(say(&stage, 1, &start).await);
    }
    let (mut other, _session) = say(&stage, ANOTHER, &start).await;
    let answered = async {
        other.write_all(rest.as_bytes()).await.expect("sent");
        read_until(&mut other, "a OK Done").await;
    };
    timeout(SOON, answered).await.expect("there is room");
    // The first one of the account past its share.
    let (waiting, _) = &mut open[IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX];
    let sent = timeout(SOON, waiting.write_all(rest.as_bytes())).await;
    assert!(sent.is_err(), "it is not read");
}

/// Whoever has a place loses it soon, and whoever waited for it has as long
/// as if it had not.
#[tokio::test(start_paused = true)]
async fn a_long_command_has_a_minute_from_its_place_on() {
    let stage = Stage::default();
    let (start, rest) = long_command();
    let first = async {
        let (_peer, session) = say(&stage, ANOTHER, &start).await;
        session.await.expect("no panic");
    };
    assert_lasts(first, IMAP_LONG_COMMAND_TIMEOUT).await;

    let _open = take_every_place(&stage).await;
    let (mut last, _session) = say(&stage, ANOTHER, &start).await;
    sleep(2 * IMAP_LONG_COMMAND_TIMEOUT - 5 * SOON).await;
    last.write_all(rest.as_bytes()).await.expect("sent");
    read_until(&mut last, "a OK Done").await;
}

#[tokio::test(start_paused = true)]
async fn the_answers_before_a_sign_in_do_not_wait_for_it() {
    let stage = Stage::default();
    let (mut peer, _session) = connect(&stage, ());
    let sent = format!("a NOOP\r\nb LOGIN {NEVER} x\r\n");
    peer.write_all(sent.as_bytes()).await.expect("sent");
    let before = read_until(&mut peer, "a OK Done");
    timeout(SOON, before).await.expect("it does not wait");
}

/// It is on the time to sign in, and its failure is that of its session.
#[tokio::test(start_paused = true)]
async fn a_handshake_has_the_time_of_its_visit_and_its_panic_is_counted() {
    let stage = Stage::default();
    let events = || std::mem::take(&mut *stage.site.events.lock().unwrap());
    let mut visit = stage.visit(());
    let made = visit.encrypt(&stage.server, ready(7)).await;
    assert_eq!(made, Some(7));
    sleep(IMAP_SIGN_IN_TIMEOUT / 2).await;
    let given_up = async {
        let made = visit.encrypt(&stage.server, pending::<()>());
        let made = timeout(2 * IMAP_SIGN_IN_TIMEOUT, made).await;
        assert_eq!(made.expect("it ends"), None);
    };
    assert_lasts(given_up, IMAP_SIGN_IN_TIMEOUT / 2).await;
    assert_eq!(events(), [Event::TimedOut]);

    let mut visit = stage.visit(());
    let fails = poll_fn(|_| -> Poll<()> { panic!("a handshake that fails on purpose") });
    assert_eq!(visit.encrypt(&stage.server, fails).await, None);
    assert_eq!(events(), [Event::SessionPanicked]);

    stage.goodbye.cancel();
    assert_eq!(visit.encrypt(&stage.server, ready(7)).await, None);
    assert_eq!(events(), []);
}

/// Every event is one a session can cause.
#[tokio::test(start_paused = true)]
async fn every_event_happens() {
    let stage = Stage::default();
    let mut seen = Vec::new();
    for (over, sent) in [
        (Over::Tls, "a LOGIN 7 x\r\n".repeat(5)),
        (Over::Tls, format!("a LOGIN {UNKNOWN_FOR_NOW} x\r\n")),
        (Over::Tls, format!("a LOGIN {LIMITED} x\r\n")),
        (Over::Tls, "a X\r\n".repeat(10)),
        (Over::Tls, "a ID ({99999}\r\n".to_owned()),
        (Over::Tls, "a ID ({99999+}\r\n".to_owned()),
        (Over::Tls, "\n".to_owned()),
        (Over::Plaintext, "a STARTTLS\r\n\r\n".to_owned()),
        (Over::Tls, format!("a LOGIN {PANICS} x\r\n")),
        (
            Over::Tls,
            format!("a LOGIN {TAKEN_BACK} \"{PASSWORD}\"\r\n"),
        ),
        (Over::Tls, String::new()),
    ] {
        seen.extend(stage.hear(over, &[sent.as_bytes()], true).await.events);
    }
    let mail = MailStore::open(&[7]).await;
    mail.append(account(7), "INBOX", &[&[]]).await;
    let lost = b"Subject: lost\r\n\r\n";
    mail.deliver(account(7), "Archive", lost, |_| {}).await;
    for blob in mail.blobs(account(7)) {
        std::fs::remove_file(blob).expect("removed");
    }
    let sent = format!(
        "a LOGIN 7 \"{PASSWORD}\"\r\nb SELECT Archive\r\nc FETCH 1 BODY.PEEK[]\r\n\
         d SEARCH {}SEEN\r\ne LOGOUT\r\n",
        "NOT ".repeat(IMAP_SEARCH_DEPTH_MAX)
    );
    let reading = Stage::over(mail.kept());
    let heard = reading.hear(Over::Tls, &[sent.as_bytes()], true).await;
    seen.extend(heard.events);
    let without_room = Stage::with_room(mail.kept(), 0);
    let too_many = vec!["x"; IMAP_LIST_PATTERNS_MAX + 1].join(" ");
    let sent = format!(
        "a LOGIN 7 \"{PASSWORD}\"\r\nb SELECT INBOX\r\nc LIST \"\" ({too_many})\r\nd LOGOUT\r\n"
    );
    // The second has an account that has no store.
    for stage in [&without_room, &stage] {
        let heard = stage.hear(Over::Tls, &[sent.as_bytes()], true).await;
        assert!(!heard.events.contains(&Event::TimedOut), "{heard:?}");
        seen.extend(heard.events);
    }
    let sent = format!("a LOGIN 7 \"{PASSWORD}\"\r\nb IDLE\r\nc NOOP\r\n");
    let heard = reading.hear(Over::Tls, &[sent.as_bytes()], true).await;
    seen.extend(heard.events);
    let sent = format!("s LOGIN {HAS_NO_PSEUDONYM} \"{PASSWORD}\"\r\n");
    let mut open = Vec::new();
    for _ in 0..=IMAP_SESSIONS_PER_ACCOUNT_MAX {
        let (mut peer, session) = connect(&stage, ());
        peer.write_all(sent.as_bytes()).await.expect("sent");
        read_until(&mut peer, "").await;
        sleep(Duration::from_millis(1)).await;
        open.push((peer, session));
    }
    // The places of the large messages, one more than there are. A clock that
    // stands still jumps while a session waits for the store, and would end
    // those that have a place: it runs until the last one waits for its own.
    tokio::time::resume();
    let large = SPOOL_MEMORY_PER_MESSAGE_BYTES + 1;
    let sent = format!("a LOGIN 7 \"{PASSWORD}\"\r\nb APPEND INBOX {{{large}}}\r\n");
    for _ in 0..IMAP_APPENDS_PER_ACCOUNT_MAX {
        let (mut peer, session) = connect(&reading, ());
        peer.write_all(sent.as_bytes()).await.expect("sent");
        read_until(&mut peer, "+ Go on").await;
        open.push((peer, session));
    }
    let last = [sent.as_bytes()];
    let uploading = open.len() - IMAP_APPENDS_PER_ACCOUNT_MAX;
    let (heard, ()) = tokio::join!(reading.hear(Over::Tls, &last, true), async {
        sleep(Duration::from_secs(1)).await;
        tokio::time::pause();
        // They send now and then, and keep their places so.
        for _ in 0..3 {
            for (peer, _) in &mut open[uploading..] {
                peer.write_all(b"x").await.expect("sent");
            }
            sleep(IMAP_APPEND_SILENCE_MAX / 2).await;
        }
    });
    assert!(
        heard
            .lines
            .iter()
            .any(|line| line.starts_with("b NO [LIMIT] "))
    );
    seen.extend(heard.events);
    seen.extend(stage.site.events.lock().unwrap().iter().copied());
    for event in Event::ALL {
        assert!(seen.contains(event), "{event:?} never happens");
    }
}
