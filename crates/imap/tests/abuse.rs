//! What one account, or whoever writes to it, takes from the others: whatever
//! is asked of whatever message, they wait for a few short jobs. No test here
//! measures a time. `docs/testing.md` says how to have them print some.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use client::{Client, Site};
use mail_store::account;
use tabellarius_imap::Event;
use tabellarius_types::limits::{
    IMAP_BYTES_READ_BYTES, IMAP_DESCRIPTION_MAX_BYTES, IMAP_FETCH_ITEMS_MAX,
    IMAP_OUTLINE_MAX_BYTES, IMAP_OUTLINE_TIMEOUT, IMAP_OUTLINES_MAX,
    IMAP_READ_JOBS_PER_ACCOUNT_MAX, IMAP_SESSIONS_PER_ACCOUNT_MAX, MESSAGE_SIZE_MAX_DEFAULT_BYTES,
};
use tokio::io::AsyncReadExt;

const BUSY: u64 = 7;
const OTHER: u64 = 8;

/// How long a message is that takes long to decode: many times what one job
/// reads.
const LONG_BYTES: usize = if cfg!(debug_assertions) {
    8 << 20
} else {
    MESSAGE_SIZE_MAX_DEFAULT_BYTES - (1 << 20)
};

/// Adds a body that takes long to decode.
fn add_long_body(mail: &mut Vec<u8>) {
    mail.extend_from_slice(b"Content-Transfer-Encoding: quoted-printable\r\n\r\n");
    mail.extend_from_slice(&b"a ".repeat(LONG_BYTES / 2));
}

/// Asks for as many bytes past the end of the first part as one command may:
/// each has all of it decoded.
fn costly() -> String {
    let item = |n: usize| format!("BINARY.PEEK[1]<{}.1>", u32::MAX as usize - n);
    let items: Vec<_> = (0..IMAP_FETCH_ITEMS_MAX).map(item).collect();
    format!("FETCH 1 ({})", items.join(" "))
}

/// `count` parts between the header of a message and its end.
fn with_parts(count: usize, part: &str, end: &[u8]) -> Vec<u8> {
    let header = "Subject: parts\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n";
    let parts = format!("--b\r\n{part}\r\n").repeat(count);
    [header.as_bytes(), parts.as_bytes(), end, b"\r\n--b--\r\n"].concat()
}

/// Prints how long `work` takes.
#[expect(clippy::disallowed_methods, reason = "nothing is judged by it")]
async fn timed<T>(what: &str, work: impl Future<Output = T>) -> T {
    let start = std::time::Instant::now();
    let done = work.await;
    println!("{what}: {:?}", start.elapsed());
    done
}

#[tokio::test]
async fn an_account_that_reads_all_it_may_keeps_no_other_from_its_mail() {
    let site = Site::of(&[BUSY, OTHER]).await;
    let mut mail = Vec::new();
    add_long_body(&mut mail);
    let inbox = "INBOX";
    site.mail.deliver(account(BUSY), inbox, &mail, |_| {}).await;
    let small = b"Subject: hi\r\n\r\nhello";
    site.mail
        .deliver(account(OTHER), inbox, small, |_| {})
        .await;
    let mut other = site.reader(OTHER).await;
    let mut busy = Vec::new();
    for _ in 0..IMAP_SESSIONS_PER_ACCOUNT_MAX {
        busy.push(site.reader(BUSY).await);
    }
    for client in &mut busy {
        client.send(&costly()).await;
    }
    // Each session is told of its command, and as many jobs as may are begun.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    // Its jobs are few at any time, whatever waits.
    let of_a_job = IMAP_BYTES_READ_BYTES + (64 << 10);
    let most = IMAP_READ_JOBS_PER_ACCOUNT_MAX as u64 * of_a_job;
    let mut peak = 0;
    for _ in 0..100 {
        peak = peak.max(site.stage.server.read_memory_in_use());
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!((1..=most).contains(&peak), "{peak}");
    for command in ["FETCH 1 BODY.PEEK[]", "FETCH 1 (BODYSTRUCTURE BINARY[1])"] {
        let told = timed(command, other.hear(command)).await;
        assert!(told[0].contains("hello") || told[0].contains("BODYSTRUCTURE"));
    }
    // None of them was read to the end meanwhile.
    for client in &mut busy {
        assert!(client.hears_nothing(), "{}", client.unread.escape_ascii());
    }
    site.stage.goodbye.cancel();
    site.stage.cut.cancel();
    for client in busy {
        client.session.await.expect("no panic");
    }
}

/// The largest description a stranger can have made of a small message.
fn endless() -> Vec<u8> {
    let list = "a,".repeat(700);
    let fields = ["From", "To", "Cc", "Bcc"].map(|name| format!("{name}: {list}\r\n"));
    let part = format!(
        "Content-Type: message/rfc822\r\n\r\n{}\r\nx",
        fields.concat()
    );
    with_parts(498, &part, b"--b\r\n\r\nthe last one")
}

#[tokio::test]
async fn a_description_is_ended_where_it_gets_too_long() {
    let site = Site::of(&[BUSY]).await;
    let parts = 990;
    let of = |media_type: &str, more: &str| {
        let part = format!(
            "Content-Type: {media_type}; name=\"a file of mine\"\r\n\
             Content-Disposition: attachment; filename=\"a file of mine\"\r\n{more}\
             Content-Transfer-Encoding: base64\r\n\r\nAAAA"
        );
        with_parts(parts, &part, b"")
    };
    let id = "Content-ID: <image001.png@01DB1234.ABCD5678>\r\n";
    let document = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    let inbox = "INBOX";
    for mail in [endless(), of(document, ""), of("image/png", id)] {
        site.mail.deliver(account(BUSY), inbox, &mail, |_| {}).await;
    }
    let mut client = site.reader(BUSY).await;
    // The codec reads each answer, or the client fails.
    for item in ["BODY", "BODYSTRUCTURE"] {
        let command = format!("FETCH 1 {item}");
        let told = timed(&command, client.hear(&command)).await;
        let length = told[0].len() as u64;
        println!("{length} bytes");
        assert!(length > IMAP_DESCRIPTION_MAX_BYTES, "{length}");
        assert!(length < IMAP_DESCRIPTION_MAX_BYTES * 3 / 2, "{length}");
        assert!(told[0].contains(" \"mixed\""));
        // The parts that are left are not begun.
        let begun = told[0].matches("\"message\" \"rfc822\"").count();
        assert!((1..100).contains(&begun), "{begun}");
        // Nothing is left out of a message anybody wrote.
        for (number, named) in [
            (2, "wordprocessingml"),
            (3, "\"<image001.png@01DB1234.ABCD5678>\""),
        ] {
            let told = client.hear(&format!("FETCH {number} {item}")).await;
            assert_eq!(told[0].matches(named).count(), parts);
        }
    }
}

/// Damages the one message there is, at `place` or somewhat after, while jobs
/// may have it open: nothing else of it changes.
fn damage(site: &Site, place: u64) {
    let blobs = site.mail.blobs(account(BUSY));
    let file = File::options().read(true).write(true).open(&blobs[0]);
    let mut file = file.expect("there");
    let mut byte = [0];
    file.seek(SeekFrom::Start(place)).expect("within it");
    file.read_exact(&mut byte).expect("read");
    file.seek(SeekFrom::Start(place)).expect("within it");
    file.write_all(&[byte[0] ^ 1]).expect("damaged");
}

/// Has a client ask for `command` and read the start of its answer alone.
async fn stall(site: &Site, user: u64, command: &str) -> Client {
    let mut client = site.reader(user).await;
    client.send(command).await;
    let first = client.stream.read_u8().await.expect("it began");
    client.unread.push(first);
    client
}

/// The rest of a message is not needed once its parts are known.
#[tokio::test]
async fn a_message_is_read_whole_once_for_its_description() {
    let site = Site::of(&[BUSY]).await;
    let part = "Content-Type: text/plain; name=\"some file\"\r\n\r\nx";
    let file = "--b\r\nContent-Type: application/octet-stream\r\n\r\n";
    let end = [file.as_bytes(), &b"a line\r\n".repeat(100_000)].concat();
    let mail = with_parts(700, part, &end);
    site.mail
        .deliver(account(BUSY), "INBOX", &mail, |_| {})
        .await;
    let mut client = stall(&site, BUSY, "FETCH 1 BODYSTRUCTURE").await;
    damage(&site, mail.len() as u64);
    let told = client.response().await;
    assert_eq!(told.matches("\"some file\"").count(), 700);
    assert_eq!(client.response().await, "t OK Done");
    // It could not be read again.
    let answer = client.ask("FETCH 1 BODYSTRUCTURE").await;
    assert!(answer.starts_with("NO [CORRUPTION]"), "{answer}");
}

/// A message whose row has not all of its parts.
fn incomplete() -> Vec<u8> {
    let part = "Content-Type: text/plain; name=\"some file\"\r\n\r\nx";
    with_parts(700, part, b"")
}

/// An account for each of `users`, with the same incomplete message.
async fn with_incomplete(users: &[u64]) -> Site {
    let site = Site::of(users).await;
    let mail = incomplete();
    for user in users {
        let user = account(*user);
        site.mail.deliver(user, "INBOX", &mail, |_| {}).await;
    }
    site
}

/// Stops the clock until this is dropped: it goes on by itself when nothing is
/// to do, so something always is.
struct Frozen(tokio::task::JoinHandle<()>);

impl Frozen {
    fn new() -> Self {
        tokio::time::pause();
        Self(tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        }))
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        self.0.abort();
        tokio::time::resume();
    }
}

const STRUCTURE: &str = "FETCH 1 BODYSTRUCTURE";

/// The room is for as many accounts, not for as many sessions of one.
#[tokio::test]
async fn an_account_keeps_the_parts_of_one_message() {
    let site = with_incomplete(&[BUSY, OTHER]).await;
    let _frozen = Frozen::new();
    let _first = stall(&site, BUSY, STRUCTURE).await;
    let mut second = site.reader(BUSY).await;
    second.send(STRUCTURE).await;
    // It is before the other one, and past its first job.
    witness(&site, BUSY).await;
    let mut other = site.reader(OTHER).await;
    other.send(STRUCTURE).await;
    while other.hears_nothing() {
        assert!(second.hears_nothing(), "both are kept");
        tokio::task::yield_now().await;
    }
    assert!(second.hears_nothing(), "both are kept");
}

/// Has several messages of `user` read, one after the other, which takes longer
/// than the start of what was asked before.
async fn witness(site: &Site, user: u64) {
    let mut client = site.reader(user).await;
    for _ in 0..20 {
        client.hear("FETCH 1 BODY.PEEK[]").await;
    }
}

/// Those who do not read what they asked for keep the parts of their messages
/// for a time, and then the room goes to who comes next.
#[tokio::test]
async fn a_slow_client_keeps_nobody_from_a_description() {
    let users: Vec<u64> = (BUSY..=BUSY + IMAP_OUTLINES_MAX as u64).collect();
    let site = with_incomplete(&users).await;
    let frozen = Frozen::new();
    let (last, slow) = users.split_last().expect("several");
    let mut stalled = Vec::new();
    for user in slow {
        // The first one of each keeps the parts, and its second one waits.
        stalled.push(stall(&site, *user, STRUCTURE).await);
        let mut second = site.reader(*user).await;
        second.send(STRUCTURE).await;
        stalled.push(second);
    }
    let mut other = site.reader(*last).await;
    // What needs no part is given at once.
    other.hear("FETCH 1 (ENVELOPE BODY.PEEK[TEXT]<0.9>)").await;
    other.send(STRUCTURE).await;
    witness(&site, *last).await;
    assert!(
        other.hears_nothing(),
        "more are kept than there is room for"
    );
    tokio::time::advance(IMAP_OUTLINE_TIMEOUT).await;
    drop(frozen);
    let whole = other.response().await;
    assert_eq!(whole.matches("\"some file\"").count(), 700);
    // They get the same in the end.
    for client in &mut stalled {
        assert_eq!(client.response().await, whole);
        assert_eq!(client.response().await, "t OK Done");
    }
}

/// Only a message made for it has more types than there is room for: the parts
/// past it are left out, and the answer has its form.
#[tokio::test]
async fn the_parts_that_are_kept_have_a_bound() {
    let site = Site::of(&[BUSY]).await;
    let header = "Content-Type: multipart/mixed; boundary=b\r\n\r\n";
    let mut mail = header.to_owned();
    let (parts, long) = (900, "x".repeat(100));
    for part in 0..parts {
        mail.push_str(&format!("--b\r\nContent-Type: a/{long}{part}\r\n\r\n\r\n"));
    }
    mail.push_str("--b--\r\n");
    site.mail
        .deliver(account(BUSY), "INBOX", mail.as_bytes(), |_| {})
        .await;
    let mut client = site.reader(BUSY).await;
    let told = client.hear(STRUCTURE).await;
    let count = told[0].matches(&long).count();
    assert!(count * long.len() <= IMAP_OUTLINE_MAX_BYTES, "{count}");
    assert!(count > 300, "{count}");
    // Every one of them can be read all the same.
    let told = client
        .hear(&format!("FETCH 1 BODY.PEEK[{parts}.MIME]"))
        .await;
    assert!(told[0].contains(&format!("{long}{}", parts - 1)));
}

/// Mail that comes waits while a message is read again for its parts, and not
/// while its bytes are read.
#[tokio::test]
async fn no_body_is_read_in_the_turn_of_a_delivery() {
    let site = Site::of(&[BUSY]).await;
    let mut mail = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n".to_vec();
    add_long_body(&mut mail);
    let part = "\r\n--b\r\nContent-Type: text/plain; name=\"some file\"\r\n\r\nx";
    mail.extend_from_slice(part.repeat(700).as_bytes());
    mail.extend_from_slice(b"\r\n--b--\r\n");
    site.mail
        .deliver(account(BUSY), "INBOX", &mail, |_| {})
        .await;
    let mut client = site.reader(BUSY).await;
    client.send(&costly()).await;
    let delivery = &site.stage.delivery;
    let turn = |is_taken: bool| async move {
        while (delivery.memory_in_use() > 0) != is_taken {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    turn(true).await;
    timed("the turn", turn(false)).await;
    assert!(client.hears_nothing(), "it was over before");
    // What the client signed in with is taken back: no job follows the one
    // under way, or it would find the damage in the middle of the body.
    for grant in &*site.stage.accounts.grants.lock().expect("not poisoned") {
        grant.cancel();
    }
    damage(&site, LONG_BYTES as u64 / 2);
    client.session.await.expect("no panic");
    assert!(!site.events().contains(&Event::MessageLost));
}
