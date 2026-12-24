//! What clients add to a Mailbox with `APPEND`.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::sync::Arc;
use std::time::Duration;

use client::{Client, Site, USER, user};
use mail_store::{MailStore, account};
use support::Stage;
use tabellarius_imap::Event;
use tabellarius_store::MailboxKey;
use tabellarius_types::limits::{
    IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES, IMAP_APPEND_SILENCE_MAX, IMAP_APPENDS_PER_ACCOUNT_MAX,
    IMAP_COMMAND_TIMEOUT, IMAP_EXCESS_BYTES_MAX, IMAP_LINGER, IMAP_STRANGER_COMMAND_MAX_BYTES,
    SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAIL: &[u8] = b"Subject: note\r\n\r\nHello.\r\n";
const TRY_CREATE: &str = "NO [TRYCREATE] There is no such Mailbox; create it first";
const TOO_BIG: &str = "NO [TOOBIG] The message is too large";

async fn uid_validity(site: &Site, name: &str) -> u32 {
    let key = MailboxKey::Name(mail_store::named(name));
    let found = site.mail.store.mailbox(user(), key).await.expect("read");
    found.expect("there").uid_validity
}

async fn count(site: &Site, name: &str) -> usize {
    let mailbox = site.mail.mailbox(user(), name).await;
    site.mail.flags(user(), mailbox).await.len()
}

/// Nothing is kept of what is not in a Mailbox.
async fn assert_no_leftover(site: &Site) {
    for _ in 0..200 {
        let spool = site.mail.store.spool();
        if spool.memory_in_use() + spool.disk_in_use() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("a message stays in the spool");
}

#[tokio::test]
async fn a_message_is_added_as_it_came_with_its_flags_and_its_date() {
    let site = Site::open().await;
    let (mut client, mut other) = (site.client().await, site.client().await);
    other.hear("SELECT Sent").await;
    client.hear("SELECT Sent").await;
    let valid = uid_validity(&site, "Sent").await;
    let command =
        "APPEND Sent (\\Seen $Forwarded \\Recent \\Deleted) \" 6-Dec-2026 09:08:07 +0530\"";
    let (told, answer) = client.append(command, MAIL).await;
    assert_eq!(answer, format!("OK [APPENDUID {valid} 1] Added"));
    assert_eq!(told, ["* 1 EXISTS"]);
    assert_eq!(other.hear("NOOP").await, ["* 1 EXISTS"]);
    let told = client
        .hear("FETCH 1 (FLAGS INTERNALDATE BODY.PEEK[])")
        .await;
    let expected = format!(
        "* 1 FETCH (FLAGS ($forwarded \\Seen \\Deleted) INTERNALDATE \"06-Dec-2026 03:38:07 +0000\" BODY[] {{{}}}\r\n{})",
        MAIL.len(),
        String::from_utf8_lossy(MAIL),
    );
    assert_eq!(told, [expected]);

    // One sent at once, twice the same: each has its own UID.
    let text = String::from_utf8_lossy(MAIL);
    for uid in [2, 3] {
        let command = format!("APPEND \"sent\" {{{}+}}\r\n{text}", MAIL.len());
        assert_eq!(client.ask(&command).await, TRY_CREATE, "names have a case");
        let command = format!("APPEND \"Sent\" {{{}+}}\r\n{text}", MAIL.len());
        let (_, answer) = client.say(&command).await;
        assert_eq!(answer, format!("OK [APPENDUID {valid} {uid}] Added"));
    }
    // Long before computers had a clock.
    let command = "APPEND Sent \"31-Dec-1901 23:59:59 +0000\"";
    let (_, answer) = client.append(command, MAIL).await;
    assert!(answer.starts_with("OK "), "{answer}");
    let told = client.hear("FETCH 4 INTERNALDATE").await;
    assert_eq!(
        told,
        ["* 4 FETCH (INTERNALDATE \"31-Dec-1901 23:59:59 +0000\")"]
    );
    // In the form of a literal8 (RFC 3516), and in that of UTF-8.
    let sent = "APPEND Sent ~{3+}\r\nA:b";
    let (_, answer) = client.say(sent).await;
    assert!(answer.starts_with("OK [APPENDUID "), "{answer}");
    let sent = "APPEND Sent UTF8 (~{3+}\r\nA:b)";
    let (_, answer) = client.say(sent).await;
    assert!(answer.starts_with("OK [APPENDUID "), "{answer}");
    assert_no_leftover(&site).await;
    assert_eq!(site.events(), []);
}

/// The answer comes in place of the call for the message.
#[tokio::test]
async fn a_message_that_would_be_refused_is_not_asked_for() {
    let site = Site::open().await;
    *site.stage.site.largest.lock().unwrap() = Some(1_000);
    let mut client = site.client().await;
    let many: Vec<_> = (0..200).map(|at| format!("k{at}")).collect();
    for (command, expected) in [
        ("APPEND Nowhere {5}", TRY_CREATE),
        ("APPEND a//b {5}", TRY_CREATE),
        ("APPEND INBOX {1001}", TOO_BIG),
        ("APPEND INBOX {4294967295}", TOO_BIG),
        ("APPEND INBOX {0}", "NO [CANNOT] The message is empty"),
        ("APPEND INBOX (\\Seen {5}", "BAD "),
        ("APPEND INBOX \"32-Dec-2026 00:00:00 +0000\" {5}", "BAD "),
        (
            &format!("APPEND INBOX ({}) {{5}}", many.join(" ")),
            "NO [LIMIT] ",
        ),
    ] {
        let answer = client.ask(command).await;
        assert!(answer.starts_with(expected), "{command}: {answer}");
        // The next command is one, not the message.
        assert_eq!(client.ask("NOOP").await, "OK Done", "{command}");
    }
    assert_eq!(count(&site, "INBOX").await, 0);
    assert_no_leftover(&site).await;
}

/// The client did not wait: the message is read, and no command is seen in
/// it.
#[tokio::test]
async fn a_message_sent_at_once_is_refused_once_it_came() {
    let site = Site::open().await;
    *site.stage.site.largest.lock().unwrap() = Some(1_000);
    let mut client = site.client().await;
    let hostile = "x\r\nz LOGOUT\r\n";
    let long = hostile.repeat(100);
    for (command, message, expected) in [
        ("APPEND Nowhere", hostile, TRY_CREATE),
        ("APPEND INBOX", &long, TOO_BIG),
        ("APPEND INBOX (", hostile, "BAD "),
    ] {
        let sent = format!("{command} {{{}+}}\r\n{message}", message.len());
        let answer = client.ask(&sent).await;
        assert!(answer.starts_with(expected), "{command}: {answer}");
        assert_eq!(client.ask("NOOP").await, "OK Done", "{command}");
    }
    // One whose end is too far is not waited for.
    let length = 1_000 + IMAP_EXCESS_BYTES_MAX + 1;
    let sent = format!("t APPEND INBOX {{{length}+}}\r\n");
    client
        .stream
        .write_all(sent.as_bytes())
        .await
        .expect("sent");
    let mut heard = String::new();
    client
        .stream
        .read_to_string(&mut heard)
        .await
        .expect("read");
    let expected = format!("t {TOO_BIG}\r\n* BYE Message too large\r\n");
    assert_eq!(heard, expected);
    let events = site.events();
    assert_eq!(events.last(), Some(&Event::CommandTooLong), "{events:?}");
    assert_eq!(count(&site, "INBOX").await, 0);
}

#[tokio::test]
async fn a_message_whose_command_does_not_end_with_it_is_not_added() {
    let site = Site::open().await;
    let mut client = site.client().await;
    for (sent, expected) in [
        ("APPEND INBOX {3+}\r\nA:b more", "BAD Invalid arguments"),
        ("APPEND INBOX {3+}\r\nA:b)", "BAD Invalid arguments"),
        ("APPEND INBOX UTF8 (~{3+}\r\nA:b", "BAD Invalid arguments"),
        // Several at once are not offered.
        ("APPEND INBOX {3+}\r\nA:b {3}", "BAD Invalid arguments"),
        (
            "APPEND INBOX {3+}\r\nA:b (\\Seen) {3}",
            "BAD Invalid arguments",
        ),
    ] {
        assert_eq!(client.ask(sent).await, expected, "{sent}");
        assert_eq!(client.ask("NOOP").await, "OK Done", "{sent}");
    }
    assert_eq!(count(&site, "INBOX").await, 0);
    assert_no_leftover(&site).await;
}

/// RFC 6855, section 4.
#[tokio::test]
async fn a_header_that_is_not_in_ascii_is_for_who_enabled_utf8() {
    let site = Site::open().await;
    let mut client = site.client().await;
    let header = "Subject: caf\u{e9}\r\n\r\nx".as_bytes();
    let body = "Subject: x\r\n\r\ncaf\u{e9}".as_bytes();
    let (_, refused) = client.append("APPEND INBOX", header).await;
    assert!(refused.starts_with("NO [CANNOT] "), "{refused}");
    let (_, added) = client.append("APPEND INBOX", body).await;
    assert!(added.starts_with("OK "), "{added}");
    client.hear("ENABLE UTF8=ACCEPT").await;
    let (_, added) = client.append("APPEND INBOX", header).await;
    assert!(added.starts_with("OK "), "{added}");
    assert_eq!(count(&site, "INBOX").await, 2);
}

/// A large message goes to a file, and the places for these are few.
#[tokio::test]
async fn large_messages_share_a_few_places() {
    let site = Site::open().await;
    let large = SPOOL_MEMORY_PER_MESSAGE_BYTES + 1;
    let mail = [b"Subject: large\r\n\r\n", &vec![b'x'; large][..]].concat();
    let mut uploading = Vec::new();
    for _ in 0..IMAP_APPENDS_PER_ACCOUNT_MAX {
        let mut client = site.client().await;
        let sent = format!("t APPEND INBOX {{{}}}\r\n", mail.len());
        client
            .stream
            .write_all(sent.as_bytes())
            .await
            .expect("sent");
        assert_eq!(client.response().await, "+ Go on");
        uploading.push(client);
    }
    let mut waiting = site.client().await;
    // One that is kept in memory needs no place.
    let (_, added) = waiting.append("APPEND INBOX", MAIL).await;
    assert!(added.starts_with("OK "), "{added}");
    let sent = format!("t APPEND INBOX {{{}}}\r\n", mail.len());
    waiting
        .stream
        .write_all(sent.as_bytes())
        .await
        .expect("sent");
    let early = tokio::time::timeout(Duration::from_millis(200), waiting.response()).await;
    assert!(early.is_err(), "{early:?}");
    // One that leaves in the middle gives its place back, and leaves nothing.
    let mut leaves = uploading.pop().expect("one");
    leaves
        .stream
        .write_all(&mail[..large / 2])
        .await
        .expect("sent");
    drop(leaves.stream);
    leaves.session.await.expect("no panic");
    assert_eq!(waiting.response().await, "+ Go on");
    for mut client in uploading.into_iter().chain([waiting]) {
        client.stream.write_all(&mail).await.expect("sent");
        client.stream.write_all(b"\r\n").await.expect("sent");
        let (_, added) = client.told().await;
        assert!(added.starts_with("OK [APPENDUID "), "{added}");
    }
    assert_eq!(
        count(&site, "INBOX").await,
        1 + IMAP_APPENDS_PER_ACCOUNT_MAX
    );
    assert_no_leftover(&site).await;
    assert_eq!(site.events(), []);
}

/// What one account announces leaves the memory of the spool to the others.
#[tokio::test]
async fn an_account_has_its_share_of_the_memory_of_the_spool() {
    let mail = MailStore::open(&[USER, USER + 1]).await;
    let site = Site {
        stage: Arc::new(Stage::over(mail.kept())),
        mail,
    };
    let spool = site.mail.store.spool();
    let announced = format!("APPEND INBOX {{{SPOOL_MEMORY_PER_MESSAGE_BYTES}}}");
    let in_memory = IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES / SPOOL_MEMORY_PER_MESSAGE_BYTES;
    let mut held = Vec::new();
    for _ in 0..in_memory + IMAP_APPENDS_PER_ACCOUNT_MAX {
        let mut client = site.client().await;
        client.send(&announced).await;
        assert_eq!(client.response().await, "+ Go on");
        held.push(client);
    }
    assert_eq!(spool.memory_in_use(), IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES);
    let mut waiting = site.client().await;
    waiting.send(&announced).await;
    waiting.assert_waits().await;
    let mut other = Client::connect(&site.stage, USER + 1).await;
    let (_, added) = other.append("APPEND INBOX", MAIL).await;
    assert!(added.starts_with("OK "), "{added}");

    // The share comes back with the messages.
    for client in held.into_iter().chain([waiting]) {
        drop(client.stream);
        client.session.await.expect("no panic");
    }
    assert_no_leftover(&site).await;
    let mut client = site.client().await;
    client.send(&announced).await;
    assert_eq!(client.response().await, "+ Go on");
    assert_eq!(spool.memory_in_use(), SPOOL_MEMORY_PER_MESSAGE_BYTES);
}

/// A command that has the room of a long one is refused at once when the
/// places are taken: who holds one waits for that room.
#[tokio::test]
async fn a_message_after_a_long_command_waits_for_no_place() {
    let site = Site::open().await;
    let large = SPOOL_MEMORY_PER_MESSAGE_BYTES + 1;
    let mut held = Vec::new();
    for _ in 0..IMAP_APPENDS_PER_ACCOUNT_MAX {
        let mut client = site.client().await;
        client.send(&format!("APPEND INBOX {{{large}}}")).await;
        assert_eq!(client.response().await, "+ Go on");
        held.push(client);
    }
    let flags = vec!["\\Seen"; IMAP_STRANGER_COMMAND_MAX_BYTES / 5].join(" ");
    let long = format!("APPEND INBOX ({flags}) {{{large}}}");
    let mut client = site.client().await;
    let soon = Duration::from_secs(10);
    let answer = tokio::time::timeout(soon, client.ask(&long)).await;
    let answer = answer.expect("it does not wait");
    assert!(answer.starts_with("NO [LIMIT] "), "{answer}");
    assert_eq!(site.events(), [Event::TooManyAppends]);

    let leaves = held.pop().expect("one");
    drop(leaves.stream);
    leaves.session.await.expect("no panic");
    client.send(&long).await;
    assert_eq!(client.response().await, "+ Go on");
}

/// The server does not wait for the rest of a message.
#[tokio::test]
async fn a_stop_and_the_end_of_the_sign_in_leave_nothing_of_a_message() {
    for is_stop in [true, false] {
        let site = Site::open().await;
        let mut client = site.client().await;
        client
            .stream
            .write_all(b"t APPEND INBOX {100}\r\n")
            .await
            .expect("sent");
        assert_eq!(client.response().await, "+ Go on");
        client.stream.write_all(b"Subject: ").await.expect("sent");
        if is_stop {
            site.stage.goodbye.cancel();
        } else {
            site.stage.accounts.grants.lock().unwrap()[0].cancel();
        }
        let mut heard = String::new();
        client
            .stream
            .read_to_string(&mut heard)
            .await
            .expect("read");
        assert!(
            heard.starts_with("* BYE ") && !heard.contains("t "),
            "{heard}"
        );
        client.session.await.expect("no panic");
        assert_eq!(count(&site, "INBOX").await, 0);
        assert_no_leftover(&site).await;
    }
}

/// What was announced and does not come gives its room back.
#[tokio::test]
async fn a_message_that_does_not_come_is_not_waited_for() {
    for begins in [false, true] {
        let site = Site::open().await;
        let mut client = site.client().await;
        // The server counts from somewhere between the two.
        let announced = tokio::time::sleep(Duration::ZERO).deadline();
        client.send("APPEND INBOX {1000}").await;
        assert_eq!(client.response().await, "+ Go on");
        tokio::time::pause();
        let accepted = tokio::time::sleep(Duration::ZERO).deadline();
        if begins {
            client.stream.write_all(b"Subject").await.expect("sent");
        }
        let mut heard = String::new();
        let read = client.stream.read_to_string(&mut heard).await;
        read.expect("read");
        assert_eq!(heard, "* BYE Too late\r\n");
        assert!(announced.elapsed() >= IMAP_APPEND_SILENCE_MAX);
        assert!(accepted.elapsed() <= IMAP_APPEND_SILENCE_MAX + IMAP_LINGER);
        tokio::time::resume();
        client.session.await.expect("no panic");
        assert_no_leftover(&site).await;
        assert_eq!(site.events(), [Event::TimedOut]);
    }
}

/// A client that sends a byte now and then does not keep its place.
#[tokio::test]
async fn a_message_that_comes_too_slowly_is_not_waited_for() {
    let mail = MailStore::open(&[USER]).await;
    let site = Site {
        stage: Arc::new(Stage::over(mail.kept())),
        mail,
    };
    let mut client = site.client().await;
    client
        .stream
        .write_all(b"t APPEND INBOX {1000}\r\n")
        .await
        .expect("sent");
    assert_eq!(client.response().await, "+ Go on");
    tokio::time::pause();
    let start = tokio::time::sleep(Duration::ZERO).deadline();
    let step = Duration::from_secs(20);
    while !client.session.is_finished() {
        let _ = client.stream.write_all(b"x").await;
        tokio::time::sleep(step).await;
        assert!(
            start.elapsed() <= IMAP_COMMAND_TIMEOUT + 3 * step,
            "it goes on"
        );
    }
    assert!(start.elapsed() >= IMAP_COMMAND_TIMEOUT);
    assert_eq!(site.events(), [Event::TimedOut]);
}

#[tokio::test]
async fn a_message_goes_to_the_account_of_its_client() {
    let mail = MailStore::open(&[USER, USER + 1]).await;
    let site = Site {
        stage: Arc::new(Stage::over(mail.kept())),
        mail,
    };
    let mut other = Client::connect(&site.stage, USER + 1).await;
    let (_, added) = other.append("APPEND INBOX", MAIL).await;
    assert!(added.starts_with("OK "), "{added}");
    assert_eq!(count(&site, "INBOX").await, 0);
    let theirs = account(USER + 1);
    let mailbox = site.mail.mailbox(theirs, "INBOX").await;
    assert_eq!(site.mail.flags(theirs, mailbox).await.len(), 1);
}
