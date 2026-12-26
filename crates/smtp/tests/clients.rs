//! What a session does with what is found out about its client: the wait before
//! the greeting, the one for the lists, and the recipients refused for them.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use scratch::Scratch;
use support::{Heard, NOW_UNIX_MS, PEER, RELAY, Stage, account, found};
use tabellarius_directory::{AccountState, Resolution, Step};
use tabellarius_smtp::{Event, Outcome, RefusedRecipients};
use tabellarius_spam::{ClientCheck, HardSignal, RefusalReason};
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::limits::{
    SMTP_COMMAND_TIMEOUT, SMTP_GREETING_WAIT, SMTP_LISTING_WAIT_MAX, SMTP_SESSION_TIMEOUT,
    SMTP_WAITING_CONNECTIONS_MAX,
};
use tabellarius_types::peer::{Peer, SendingClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

const BEGIN: &str = "EHLO a\r\nMAIL FROM:<sender@example.net>\r\n";
const FIRST: &str = "RCPT TO:<user01@example.org>\r\n";
const SECOND: &str = "RCPT TO:<user02@example.org>\r\n";
const MESSAGE: &str = "DATA\r\na\r\n.\r\n";
const LISTED: &str = "550 5.7.1";
const TAKEN: &str = "250 2.1.5";
const STORED: &str = "250 2.0.0";
const SOON: Duration = Duration::from_millis(300);

fn now() -> Instant {
    sleep(Duration::ZERO).deadline()
}

fn list() -> &'static Service {
    Service::named("spamhaus-zen").expect("in the catalog")
}

/// Has the list say after `time` whether it has the client.
fn answer_after(stage: &Stage, time: Duration, has_it: bool) {
    stage.check_clients_with(move || ClientCheck::scripted(list(), true, time, has_it));
}

/// Has a peer that says `sent` at once and leaves. Gives what it heard, and how
/// long that took: it ends the wait before the greeting itself.
async fn say(stage: &Stage, sent: &str) -> (Heard, Duration) {
    let began = now();
    let heard = stage.say(sent).await;
    (heard, (now() - began))
}

/// The codes after those of [`BEGIN`] and the greeting.
fn codes(heard: &Heard) -> Vec<String> {
    let codes = heard.codes();
    assert_eq!(codes[..3], ["220", "250", "250 2.1.0"]);
    codes[3..].to_vec()
}

fn refused(stage: &Stage) -> Vec<RefusedRecipients> {
    std::mem::take(&mut *stage.site.refused.lock().unwrap())
}

fn looked_up(stage: &Stage) -> Vec<Peer> {
    std::mem::take(&mut *stage.site.looked_up.lock().unwrap())
}

/// Reads what `peer` is answered up to a reply that starts with `last`.
async fn read_until(peer: &mut DuplexStream, last: &str) -> String {
    let mut heard = String::new();
    let mut part = [0; 1 << 10];
    while !heard.lines().any(|line| line.starts_with(last)) {
        let read = peer.read(&mut part).await.expect("read");
        assert!(read > 0, "closed before {last}: {heard}");
        heard += std::str::from_utf8(&part[..read]).expect("replies are text");
    }
    heard
}

/// Has every message stored, and gives whether the peers of them talked early.
fn note_early_talk(stage: &Stage) -> Arc<Mutex<Vec<bool>>> {
    let noted: Arc<Mutex<Vec<bool>>> = Arc::default();
    let told = Arc::clone(&noted);
    stage.answer_with(move |message| {
        told.lock().unwrap().push(message.session.talked_early);
        Outcome::Stored
    });
    noted
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_talks_before_its_greeting_is_told_apart_and_answered() {
    let scratch = Scratch::open("early").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, Duration::ZERO, false);
    let noted = note_early_talk(&stage);
    let whole = format!("{BEGIN}{FIRST}{MESSAGE}{BEGIN}{FIRST}{MESSAGE}QUIT\r\n");

    // It ends its wait, and nothing it said is lost.
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        sleep(SOON).await;
        peer.write_all(whole.as_bytes()).await.expect("sent");
        let began = now();
        let mut heard = String::new();
        peer.read_to_string(&mut heard).await.expect("read");
        assert!((now() - began) < SOON, "{:?}", (now() - began));
        heard
    };
    let ((), heard) = tokio::join!(stage.serve(stream, PEER), talk);
    assert!(heard.starts_with("220 "), "{heard}");
    assert_eq!(heard.matches(TAKEN).count(), 2, "{heard}");
    // It is so for its whole session.
    assert_eq!(std::mem::take(&mut *noted.lock().unwrap()), [true, true]);

    // One that waits for its turn has a second of it.
    let (mut peer, stream) = duplex(1 << 16);
    let began = now();
    let talk = async {
        read_until(&mut peer, "220 ").await;
        assert_eq!((now() - began), SMTP_GREETING_WAIT);
        peer.write_all(whole.as_bytes()).await.expect("sent");
        read_until(&mut peer, "221 ").await;
    };
    tokio::join!(stage.serve(stream, PEER), talk);
    assert_eq!(*noted.lock().unwrap(), [false, false]);
}

#[tokio::test(start_paused = true)]
async fn a_peer_there_is_nothing_to_judge_of_is_greeted_at_once() {
    let scratch = Scratch::open("not-early").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let greeted_after = async |peer_address| {
        let (mut peer, stream) = duplex(1 << 16);
        let began = now();
        let talk = async {
            read_until(&mut peer, "220 ").await;
            drop(peer);
            now() - began
        };
        tokio::join!(stage.serve(stream, peer_address), talk).1
    };
    assert_eq!(greeted_after(PEER).await, Duration::ZERO);
    answer_after(&stage, Duration::ZERO, false);
    assert_eq!(greeted_after(PEER).await, SMTP_GREETING_WAIT);
    // It speaks for others.
    assert_eq!(greeted_after(RELAY).await, Duration::ZERO);

    let noted = note_early_talk(&stage);
    let whole = format!("{BEGIN}{FIRST}{MESSAGE}");
    stage.hear_from(RELAY, &[whole.as_bytes()], false).await;
    assert_eq!(*noted.lock().unwrap(), [false]);
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_the_greeting_ends_with_the_peer_and_with_the_server() {
    let scratch = Scratch::open("early-ends").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, Duration::ZERO, false);
    let (heard, took) = say(&stage, "").await;
    assert_eq!((heard.lines.len(), took), (0, Duration::ZERO));

    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        sleep(SOON).await;
        let began = now();
        stage.goodbye.cancel();
        let heard = read_until(&mut peer, "421 4.3.2").await;
        assert_eq!(
            (heard.lines().count(), (now() - began)),
            (1, Duration::ZERO)
        );
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);
}

/// Each recipient is refused with the name of the list, and there is one row
/// however the transaction ends.
#[tokio::test(start_paused = true)]
async fn a_client_on_a_list_has_its_recipients_refused() {
    let scratch = Scratch::open("listed").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, SOON, true);
    for (end, last) in [
        ("", None),
        ("RSET\r\n", Some("250 2.2.0")),
        ("QUIT\r\n", Some("221 2.0.0")),
        ("EHLO b\r\n", Some("250")),
        ("DATA\r\n", Some("554 5.5.1")),
    ] {
        let (heard, took) = say(&stage, &format!("{BEGIN}{FIRST}{SECOND}{end}")).await;
        // The second one is told what is known by then.
        assert_eq!(took, SOON, "{end:?}");
        let mut expected = vec![LISTED, LISTED];
        expected.extend(last);
        assert_eq!(codes(&heard), expected, "{end:?}");
        let refusals = heard.lines.iter().filter(|line| line.starts_with(LISTED));
        for line in refusals {
            assert!(line.contains(list().name()), "{line}");
            assert!(line.contains(list().removal), "{line}");
        }
        let expected = [
            Event::RecipientRefused,
            Event::ListedClientRefused,
            Event::RecipientRefused,
            Event::ListedClientRefused,
        ];
        assert_eq!(heard.events[..4], expected, "{end:?}");
        let row = RefusedRecipients {
            peer: Peer::direct(PEER),
            list: list().name(),
            sender: Some("sender@example.net".to_owned()),
            recipients: ["user01@example.org", "user02@example.org"]
                .map(str::to_owned)
                .into(),
            at_unix_ms: NOW_UNIX_MS,
        };
        assert_eq!(refused(&stage), [row], "{end:?}");
        // It is asked about once, and its sender, who sends nothing, is not.
        assert_eq!(looked_up(&stage).len(), 1, "{end:?}");
        assert_eq!(*stage.site.checked.lock().unwrap(), []);
    }

    // One row for each transaction.
    let twice = format!("{BEGIN}{FIRST}RSET\r\nMAIL FROM:<>\r\n{SECOND}");
    say(&stage, &twice).await;
    let rows = refused(&stage);
    let senders: Vec<_> = rows.iter().map(|row| row.sender.as_deref()).collect();
    assert_eq!(senders, [Some("sender@example.net"), None]);
}

#[tokio::test(start_paused = true)]
async fn a_listed_client_that_goes_on_naming_recipients_is_cut_off() {
    let scratch = Scratch::open("listed-many").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, SOON, true);
    let (heard, _) = say(&stage, &format!("{BEGIN}{}", FIRST.repeat(1_000))).await;
    let codes = codes(&heard);
    let (last, before) = codes.split_last().expect("a reply");
    assert_eq!(last, "421 4.7.0");
    assert!(before.iter().all(|code| code == LISTED), "{before:?}");
    let rows = refused(&stage);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].recipients.len(), before.len());
}

#[tokio::test(start_paused = true)]
async fn a_client_on_no_list_has_its_recipients_taken_once_they_said_so() {
    let scratch = Scratch::open("unlisted").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (answers_after, waits) in [
        (SOON, SOON),
        // Too late: who judges the message has the answer.
        (SMTP_LISTING_WAIT_MAX * 2, SMTP_LISTING_WAIT_MAX),
    ] {
        answer_after(&stage, answers_after, false);
        let (heard, took) = say(&stage, &format!("{BEGIN}{FIRST}{SECOND}{MESSAGE}")).await;
        assert_eq!(codes(&heard), [TAKEN, TAKEN, "354", STORED]);
        // One of them waits.
        assert_eq!(took, waits);
        assert_eq!(heard.delivered.len(), 1);
        assert_eq!(refused(&stage), []);
        assert_eq!(looked_up(&stage), [Peer::direct(PEER)]);
    }

    // A list nobody has to wait for says it later.
    stage.check_clients_with(|| ClientCheck::scripted(list(), false, SOON, true));
    let (heard, took) = say(&stage, &format!("{BEGIN}{FIRST}{MESSAGE}")).await;
    assert_eq!(codes(&heard), [TAKEN, "354", STORED]);
    assert_eq!(took, Duration::ZERO);
}

/// The answer that comes between two recipients is for the second.
#[tokio::test(start_paused = true)]
async fn a_late_answer_refuses_the_recipients_that_come_after_it() {
    let scratch = Scratch::open("late").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, SMTP_LISTING_WAIT_MAX + SOON, true);
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        let sent = format!("{BEGIN}{FIRST}");
        peer.write_all(sent.as_bytes()).await.expect("sent");
        read_until(&mut peer, TAKEN).await;
        sleep(2 * SOON).await;
        let sent = format!("{SECOND}{MESSAGE}");
        peer.write_all(sent.as_bytes()).await.expect("sent");
        let heard = read_until(&mut peer, STORED).await;
        assert!(heard.starts_with(LISTED), "{heard}");
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);
    let delivered = std::mem::take(&mut *stage.delivery.delivered.lock().unwrap());
    let recipients = &delivered[0].envelope.recipients;
    assert_eq!(recipients.len(), 1);
    assert_eq!(recipients[0].accounts, [account(1)]);
    assert_eq!(refused(&stage)[0].recipients, ["user02@example.org"]);
}

/// Who is refused by mistake can write to `postmaster`, and does not wait for
/// it.
#[tokio::test(start_paused = true)]
async fn a_client_on_a_list_reaches_the_reserved_addresses() {
    let scratch = Scratch::open("listed-reserved").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let Resolution::Found(mut reserved) = found(&[1], AccountState::Active, None) else {
        unreachable!("it is found")
    };
    reserved.step = Step::Reserved;
    let reserved = Resolution::Found(reserved);
    stage.site.set("postmaster", Some("example.org"), reserved);
    let postmaster = "RCPT TO:<postmaster@example.org>\r\n";
    answer_after(&stage, SOON, true);
    let (heard, took) = say(&stage, &format!("{BEGIN}{postmaster}{MESSAGE}")).await;
    assert_eq!(codes(&heard), [TAKEN, "354", STORED]);
    assert_eq!(took, Duration::ZERO);

    // A recipient refused takes no place from the one after it.
    let mixed = format!("{BEGIN}{FIRST}{postmaster}{SECOND}{MESSAGE}");
    let (heard, _) = say(&stage, &mixed).await;
    assert_eq!(codes(&heard), [LISTED, TAKEN, LISTED, "354", STORED]);
    assert_eq!(refused(&stage)[0].recipients.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_asked_about_a_client_that_names_no_account() {
    let scratch = Scratch::open("listed-nobody").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, SOON, true);
    let nobody = "RCPT TO:<nobody@example.org>\r\nRCPT TO:<a@elsewhere.example>\r\n\
                  RCPT TO:<closed@example.org>\r\n";
    let (heard, took) = say(&stage, &format!("{BEGIN}{nobody}")).await;
    assert_eq!(codes(&heard), ["550 5.1.1", "550 5.7.1", "550 5.2.1"]);
    assert_eq!(took, Duration::ZERO);
    assert_eq!((looked_up(&stage), refused(&stage)), (vec![], vec![]));
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_the_lists_ends_with_the_server() {
    let scratch = Scratch::open("listed-stop").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, SMTP_LISTING_WAIT_MAX, true);
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        let sent = format!("{BEGIN}{FIRST}");
        peer.write_all(sent.as_bytes()).await.expect("sent");
        // All there is to say before is said before.
        read_until(&mut peer, "250 2.1.0").await;
        let began = now();
        stage.goodbye.cancel();
        let heard = read_until(&mut peer, "421 4.3.2").await;
        assert_eq!(
            (heard.lines().count(), (now() - began)),
            (1, Duration::ZERO)
        );
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);
}

/// The session is over before the list answers.
#[tokio::test(start_paused = true)]
async fn the_wait_for_the_lists_ends_with_the_time_of_the_session() {
    let scratch = Scratch::open("listed-late").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, SMTP_LISTING_WAIT_MAX * 2, true);
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        let ends_at = now() + SMTP_SESSION_TIMEOUT;
        read_until(&mut peer, "220").await;
        let last_at = ends_at - SMTP_LISTING_WAIT_MAX / 2;
        while now() < last_at {
            let left = last_at - now();
            sleep(left.min(SMTP_COMMAND_TIMEOUT / 2)).await;
            peer.write_all(b"NOOP\r\n").await.expect("sent");
            read_until(&mut peer, "250").await;
        }
        let sent = format!("{BEGIN}{FIRST}");
        peer.write_all(sent.as_bytes()).await.expect("sent");
        read_until(&mut peer, "250 2.1.0").await;
        let heard = read_until(&mut peer, "421 4.4.2").await;
        assert_eq!(heard.lines().count(), 1, "{heard}");
        assert!(now() - ends_at < SOON, "{:?}", now() - ends_at);
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);
}

/// The lists and the DNS are asked about a client once, however many messages it
/// sends, and one recipient of the session waits.
#[tokio::test(start_paused = true)]
async fn a_client_is_asked_about_once_in_a_session() {
    let scratch = Scratch::open("listed-once").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // The one of a client no list answers about in time.
    answer_after(&stage, SMTP_LISTING_WAIT_MAX * 100, true);
    let one = format!("MAIL FROM:<sender@example.net>\r\n{FIRST}{MESSAGE}");
    let whole = format!("EHLO a\r\n{one}RSET\r\n{one}EHLO b\r\n{}", one.repeat(47));
    let checks: Arc<Mutex<Vec<Option<ClientCheck>>>> = Arc::default();
    let told = Arc::clone(&checks);
    stage.answer_with(move |message| {
        let check = message.session.client_check.clone();
        told.lock().unwrap().push(check);
        Outcome::Stored
    });
    let (_, took) = say(&stage, &whole).await;
    let checks = std::mem::take(&mut *checks.lock().unwrap());
    assert_eq!(checks.len(), 49);
    assert!(checks[0].is_some() && checks.iter().all(|check| *check == checks[0]));
    assert_eq!(looked_up(&stage).len(), 1);
    assert_eq!(took, SMTP_LISTING_WAIT_MAX);

    // Every message of a listed client is refused, with a row of its own.
    answer_after(&stage, SOON, true);
    let named = format!("MAIL FROM:<>\r\n{FIRST}RSET\r\n").repeat(10);
    let (_, took) = say(&stage, &format!("EHLO a\r\n{named}")).await;
    assert_eq!((refused(&stage).len(), looked_up(&stage).len()), (10, 1));
    assert_eq!(took, SOON);

    // Another client of a relay is another one, and the peer is not its client.
    let forward = |address: &str| format!("XFORWARD ADDR={address}\r\n{one}");
    let [first, second] = ["198.51.100.7", "198.51.100.8"].map(forward);
    answer_after(&stage, SOON, false);
    let sent = format!("EHLO a\r\n{first}{first}{second}{first}");
    let heard = stage.hear_from(RELAY, &[sent.as_bytes()], false).await;
    assert_eq!(heard.delivered.len(), 4);
    let asked = looked_up(&stage);
    let asked = asked.iter().map(|peer| match peer.sending_client() {
        SendingClient::Relayed { address, .. } => address.to_string(),
        _ => panic!("{peer:?}"),
    });
    let asked: Vec<_> = asked.collect();
    assert_eq!(asked, ["198.51.100.7", "198.51.100.8", "198.51.100.7"]);
}

/// An answer that was lost is asked for again at the next message, and refuses the
/// client from then on.
#[tokio::test(start_paused = true)]
async fn what_had_no_answer_is_asked_again_at_the_next_message() {
    let scratch = Scratch::open("listed-lost").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let asked = Arc::new(Mutex::new(0));
    let count = Arc::clone(&asked);
    stage.check_clients_with(move || {
        let mut asked = count.lock().unwrap();
        *asked += 1;
        match *asked {
            1 | 2 => ClientCheck::without_answer(list()),
            _ => ClientCheck::scripted(list(), true, SOON, true),
        }
    });
    let one = format!("MAIL FROM:<sender@example.net>\r\n{FIRST}{SECOND}{MESSAGE}");
    let sent = format!("EHLO a\r\n{one}{one}{one}RSET\r\n{one}");
    let heard = stage.say(&sent).await;
    let taken = heard.lines.iter().filter(|line| line.starts_with(TAKEN));
    assert_eq!((taken.count(), heard.delivered.len()), (4, 2));
    let listed = heard.lines.iter().filter(|line| line.starts_with(LISTED));
    assert_eq!(listed.count(), 4);
    // Once for each message, and no more once there is an answer.
    assert_eq!(*asked.lock().unwrap(), 3);
}

/// A session goes on for as long as messages come: what is known of its client does
/// not.
#[tokio::test(start_paused = true)]
async fn a_client_is_asked_about_again_after_the_time_of_a_session() {
    let scratch = Scratch::open("listed-again").await;
    let stage = Stage::new(scratch.store.spool().clone());
    answer_after(&stage, Duration::ZERO, false);
    let (mut peer, stream) = duplex(1 << 16);
    let talk = async {
        let one = format!("{BEGIN}{FIRST}{MESSAGE}");
        let mut asked = Vec::new();
        for _ in 0..3 {
            peer.write_all(one.as_bytes()).await.expect("sent");
            read_until(&mut peer, STORED).await;
            asked.push(looked_up(&stage).len());
            let next = now() + SMTP_SESSION_TIMEOUT * 2 / 3;
            while now() < next {
                sleep(SMTP_COMMAND_TIMEOUT / 2).await;
                peer.write_all(b"NOOP\r\n").await.expect("sent");
                read_until(&mut peer, "250").await;
            }
        }
        assert_eq!(asked, [1, 0, 1]);
        drop(peer);
    };
    tokio::join!(stage.serve(stream, PEER), talk);
}

/// The sessions that wait leave half of the places to those that do not.
#[tokio::test(start_paused = true)]
async fn nobody_waits_once_half_of_the_places_are_taken() {
    let scratch = Scratch::open("listed-full").await;
    let stage = Arc::new(Stage::new(scratch.store.spool().clone()));
    answer_after(&stage, SOON, true);
    let mut sessions = JoinSet::new();
    let mut peers = Vec::new();
    for _ in 0..SMTP_WAITING_CONNECTIONS_MAX {
        let (peer, stream) = duplex(1 << 10);
        let stage = Arc::clone(&stage);
        sessions.spawn(async move { stage.serve(stream, PEER).await });
        peers.push(peer);
    }
    sleep(2 * SMTP_GREETING_WAIT).await;
    let left_out = |heard: &Heard| {
        let events = heard.events.iter();
        events.filter(|event| **event == Event::WaitLeftOut).count()
    };

    // It is taken: the message is judged once it is there.
    let whole = format!("{BEGIN}{FIRST}{SECOND}{MESSAGE}");
    let (heard, took) = say(&stage, &whole).await;
    assert_eq!(codes(&heard), [TAKEN, TAKEN, "354", STORED]);
    assert_eq!((took, left_out(&heard)), (Duration::ZERO, 2));

    peers.pop();
    sessions.join_next().await.expect("one").expect("it ended");
    let (heard, took) = say(&stage, &whole).await;
    // The lines of the message are no commands.
    assert_eq!(codes(&heard)[..3], [LISTED, LISTED, "554 5.5.1"]);
    assert_eq!((took, left_out(&heard)), (SOON, 0));
}

/// The client learns at the end of the message what it would have at its
/// recipient.
#[tokio::test(start_paused = true)]
async fn a_message_refused_for_a_list_is_told_which() {
    let scratch = Scratch::open("listed-message").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let refuse = |signal| {
        stage.answer_with(move |_| Outcome::Rejected(RefusalReason::Hard(signal)));
    };
    let last = async || {
        let whole = format!("{BEGIN}{FIRST}{MESSAGE}");
        let (heard, _) = say(&stage, &whole).await;
        heard.lines.last().expect("a reply").clone()
    };
    refuse(HardSignal::HighConfidenceListing);
    assert!(!last().await.contains(list().name()));
    // Its answer is there when the message is refused.
    stage.check_clients_with(|| ClientCheck::scripted(list(), false, Duration::ZERO, true));
    let gate = tokio_util::sync::CancellationToken::new();
    *stage.delivery.gate.lock().unwrap() = Some(gate.clone());
    let opens = async {
        sleep(SOON).await;
        gate.cancel();
    };
    let (line, ()) = tokio::join!(last(), opens);
    assert!(line.starts_with(LISTED), "{line}");
    assert!(line.contains(list().name()), "{line}");
    refuse(HardSignal::DmarcReject);
    assert!(!last().await.contains(list().name()));
}
