//! `IDLE` (RFC 2177): what a client that waits is told, when, and how it ends.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::sync::Arc;
use std::time::Duration;

use client::{Client, Site, user};
use mail_store::{AT, MailStore, named};
use tabellarius_imap::Event;
use tabellarius_store::{ACCOUNT_IDLE_CLOSE, DatabaseName, FlagAction, MailboxOp};
use tabellarius_types::limits::{
    IMAP_COMMAND_TIMEOUT, IMAP_IDLE_GROUPING, IMAP_IDLE_TIMEOUT, MAIL_OP_MESSAGES_MAX,
};
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

const _: () = assert!(
    IMAP_IDLE_GROUPING.as_millis() < 1_000,
    "a client in IDLE is told of a new message within a second"
);

/// Longer than anything here takes.
const LONG: Duration = Duration::from_secs(60);

/// Has `client` wait. Nothing changed before.
async fn wait(client: &mut Client) {
    client.send("IDLE").await;
    assert_eq!(client.response().await, "+ Idling");
}

async fn hear(client: &mut Client) -> String {
    timeout(LONG, client.response()).await.expect("told")
}

/// What is told before `IDLE` ends.
async fn done(client: &mut Client) -> Vec<String> {
    client.stream.write_all(b"DONE\r\n").await.expect("sent");
    let (told, answer) = client.told().await;
    assert_eq!(answer, "OK Done");
    told
}

/// Fails unless the server ended the session.
async fn assert_closed(mut client: Client) {
    let read = timeout(LONG, client.stream.read_u8()).await;
    assert!(read.expect("closed").is_err());
    client.stream.shutdown().await.expect("closed");
    client.session.await.expect("no panic");
}

#[tokio::test]
async fn what_changes_is_told_while_the_client_waits() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[], &[]]).await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    // What came before it is told first.
    site.mail.append(user(), "INBOX", &[&[]]).await;
    client.send("IDLE").await;
    assert_eq!(client.response().await, "* 3 EXISTS");
    assert_eq!(client.response().await, "+ Idling");

    site.mail.append(user(), "INBOX", &[&[]]).await;
    assert_eq!(hear(&mut client).await, "* 4 EXISTS");
    let change = (FlagAction::Add, &["$seen"][..], false);
    site.mail.flag(user(), inbox, &[2], change).await;
    let changed = "* 2 FETCH (UID 2 FLAGS (\\Seen))";
    assert_eq!(hear(&mut client).await, changed);
    let remove = MailboxOp::remove_messages(inbox, vec![1, 3]);
    site.mail.act(user(), [remove]).await;
    assert_eq!(hear(&mut client).await, "* 3 EXPUNGE");
    assert_eq!(hear(&mut client).await, "* 1 EXPUNGE");

    // Another Mailbox is none of its concern.
    site.mail.append(user(), "Sent", &[&[]]).await;
    assert_eq!(done(&mut client).await, [""; 0]);
    let seen = client.hear("FETCH 1:* (UID)").await;
    assert_eq!(seen, ["* 1 FETCH (UID 2)", "* 2 FETCH (UID 4)"]);
    client.leave().await;
    assert_eq!(site.events(), []);
}

#[tokio::test]
async fn done_ends_it_in_any_case_and_tells_what_waits() {
    let site = Site::open().await;
    let mut client = site.reader(7).await;
    for end in ["DONE", "done", "Done"] {
        wait(&mut client).await;
        let sent = format!("{end}\r\nn NOOP\r\n");
        client
            .stream
            .write_all(sent.as_bytes())
            .await
            .expect("sent");
        assert_eq!(client.response().await, "t OK Done");
        assert_eq!(client.response().await, "n OK Done");
    }
    // Read at once, whatever the grouping.
    let mut count = 0;
    for _ in 0..10 {
        wait(&mut client).await;
        site.mail.append(user(), "INBOX", &[&[]]).await;
        count += 1;
        assert_eq!(done(&mut client).await, [format!("* {count} EXISTS")]);
    }
}

#[tokio::test]
async fn anything_else_than_done_ends_the_session() {
    let site = Site::open().await;
    let long = "x".repeat(20_000);
    for sent in ["DONE now", "n NOOP", "", "DONE {3}", &long] {
        let mut client = site.reader(7).await;
        wait(&mut client).await;
        client
            .stream
            .write_all(sent.as_bytes())
            .await
            .expect("sent");
        client.stream.write_all(b"\r\n").await.expect("sent");
        assert_eq!(client.response().await, "t BAD Only DONE ends IDLE");
        let goodbye = "* BYE Something else than DONE came";
        assert_eq!(client.response().await, goodbye);
        assert_closed(client).await;
        assert_eq!(site.events(), [Event::IdleBroken]);
    }
}

/// Ranges are merged, whatever the pages they are read in.
#[tokio::test]
async fn a_thousand_messages_that_leave_are_one_answer_for_qresync() {
    let site = Site::open().await;
    let count = MAIL_OP_MESSAGES_MAX as u32;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    site.mail.fill(user(), "INBOX", u64::from(count) + 2).await;
    let mut client = site.client().await;
    client.hear("ENABLE QRESYNC").await;
    client.hear("SELECT INBOX").await;
    wait(&mut client).await;
    let gone = (2..=count + 1).collect();
    let remove = MailboxOp::remove_messages(inbox, gone);
    site.mail.act(user(), [remove]).await;
    let expected = format!("* VANISHED 2:{}", count + 1);
    assert_eq!(hear(&mut client).await, expected);
    // The client may leave now, and come back with this.
    let told = hear(&mut client).await;
    assert!(told.starts_with("* OK [HIGHESTMODSEQ "), "{told}");
    assert_eq!(done(&mut client).await, [""; 0]);
}

#[tokio::test]
async fn a_message_that_comes_and_goes_has_no_wrong_number() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[]]).await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let mut client = site.reader(7).await;
    wait(&mut client).await;
    let mut count = 1;
    for uid in 2..40 {
        site.mail.append(user(), "INBOX", &[&[]]).await;
        let remove = MailboxOp::remove_messages(inbox, vec![uid]);
        site.mail.act(user(), [remove]).await;
    }
    for told in done(&mut client).await {
        let (number, what) = told[2..].split_once(' ').expect("a number");
        let number: u32 = number.parse().expect("a number");
        match what {
            "EXISTS" => {
                assert!(number > count, "{told}");
                count = number;
            }
            "EXPUNGE" => {
                assert!((2..=count).contains(&number), "{told}");
                count -= 1;
            }
            _ => panic!("{told}"),
        }
    }
    assert_eq!(count, 1);
}

/// The client reads slowly what changed before, and meanwhile a message leaves.
#[tokio::test]
async fn what_is_committed_before_the_client_waits_is_told() {
    let site = Site::open().await;
    let count = 200;
    site.mail
        .append(user(), "INBOX", &vec![&[][..]; count])
        .await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let mut client = site.reader(7).await;
    let all: Vec<u32> = (1..=count as u32).collect();
    let words: Vec<String> = (0..20).map(|at| format!("word{at}")).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let change = (FlagAction::Add, &words[..], false);
    site.mail.flag(user(), inbox, &all, change).await;
    client.send("IDLE").await;
    // Its first line means that the removals were looked for.
    client.response().await;
    let remove = MailboxOp::remove_messages(inbox, vec![9]);
    site.mail.act(user(), [remove]).await;
    while hear(&mut client).await != "+ Idling" {}
    assert_eq!(hear(&mut client).await, "* 9 EXPUNGE");
}

/// Nothing is asked of the store while nobody commits, and nothing is lost by
/// it.
#[tokio::test]
async fn an_idle_account_closes_under_the_clients_that_wait() {
    let clock = Arc::new(ManualClock::new(AT));
    let site = Site::over(MailStore::with_clock(&[7], clock.clone()).await);
    let mut clients = [site.reader(7).await, site.reader(7).await];
    for client in &mut clients {
        wait(client).await;
    }
    let store = &site.mail.store;
    for count in 1..=3 {
        store.wait_released(user());
        clock.elapse(ACCOUNT_IDLE_CLOSE);
        let closed = store.close_idle_accounts().await.expect("closed");
        assert_eq!(closed.closed, [user()]);
        // It stays so.
        sleep(2 * IMAP_IDLE_GROUPING).await;
        assert_eq!(store.open_accounts().expect("open"), []);
        site.mail.append(user(), "INBOX", &[&[]]).await;
        for client in &mut clients {
            assert_eq!(hear(client).await, format!("* {count} EXISTS"));
        }
    }
}

#[tokio::test]
async fn a_burst_is_told_in_a_few_answers() {
    let site = Site::open().await;
    let mut client = site.reader(7).await;
    wait(&mut client).await;
    let started = SystemClock.monotonic();
    for _ in 0..40 {
        site.mail.append(user(), "INBOX", &[&[]]).await;
    }
    let mut answers = 1;
    while hear(&mut client).await != "* 40 EXISTS" {
        answers += 1;
    }
    let took = SystemClock.monotonic() - started;
    let readings = took.as_millis() / IMAP_IDLE_GROUPING.as_millis();
    assert!(answers <= readings + 1, "{answers} in {readings}");
}

#[tokio::test]
async fn without_a_mailbox_the_client_waits_and_hears_nothing() {
    let site = Site::open().await;
    let mut client = site.client().await;
    wait(&mut client).await;
    site.mail.append(user(), "INBOX", &[&[]]).await;
    sleep(2 * IMAP_IDLE_GROUPING).await;
    assert_eq!(done(&mut client).await, [""; 0]);

    // One whose Mailbox is deleted is told so, once.
    client.hear("CREATE Work").await;
    client.hear("SELECT Work").await;
    wait(&mut client).await;
    let mut other = site.client().await;
    other.hear("DELETE Work").await;
    let gone = "* NO [NONEXISTENT] The selected Mailbox was deleted";
    assert_eq!(hear(&mut client).await, gone);
    site.mail.append(user(), "INBOX", &[&[]]).await;
    sleep(2 * IMAP_IDLE_GROUPING).await;
    assert_eq!(done(&mut client).await, [""; 0]);
}

#[tokio::test]
async fn whoever_waits_is_told_why_the_session_ends() {
    let site = Site::open().await;
    let mut suspended = site.reader(7).await;
    wait(&mut suspended).await;
    site.stage.accounts.grants.lock().unwrap()[0].cancel();
    let answer = hear(&mut suspended).await;
    assert_eq!(answer, "* BYE This sign-in was taken back");
    assert_closed(suspended).await;

    let mut waiting = [site.reader(7).await, site.client().await];
    for client in &mut waiting {
        wait(client).await;
    }
    site.stage.goodbye.cancel();
    for mut client in waiting {
        assert_eq!(hear(&mut client).await, "* BYE The server is stopping");
        assert_closed(client).await;
    }
}

/// Else its client would wait for nothing.
#[tokio::test]
async fn a_store_that_cannot_answer_ends_the_session() {
    let site = Site::open().await;
    let mut client = site.reader(7).await;
    let mut late = site.reader(7).await;
    wait(&mut client).await;
    let database = DatabaseName::Account(user());
    let lost = "ALTER TABLE unsubscribed RENAME TO lost".to_owned();
    site.mail.store.tamper(database, lost).await.expect("lost");
    let create = MailboxOp::create_mailbox(named("Work"));
    site.mail.act(user(), [create]).await;
    let goodbye = "* BYE [UNAVAILABLE] Come back later";
    assert_eq!(hear(&mut client).await, goodbye);
    assert_closed(client).await;
    assert_eq!(site.events(), [Event::MailUnavailable]);
    // Whoever does not wait yet is told not to.
    assert_eq!(late.ask("IDLE").await, "NO [UNAVAILABLE] Try again later");
    assert_eq!(site.events(), [Event::MailUnavailable]);
}

/// The time runs from the start: what is told meanwhile gives no more.
#[tokio::test]
async fn whoever_waits_for_too_long_is_told_so() {
    let site = Site::open().await;
    let mut client = site.reader(7).await;
    wait(&mut client).await;
    tokio::time::pause();
    tokio::time::advance(IMAP_IDLE_TIMEOUT / 2).await;
    tokio::time::resume();
    // More than a write, which has a time of its own.
    let count = 1_000;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    site.mail
        .append(user(), "INBOX", &vec![&[][..]; count])
        .await;
    assert_eq!(hear(&mut client).await, format!("* {count} EXISTS"));
    let all: Vec<u32> = (1..=count as u32).collect();
    let change = (FlagAction::Add, &["$seen"][..], false);
    site.mail.flag(user(), inbox, &all, change).await;
    for _ in &all {
        assert!(hear(&mut client).await.contains("FETCH"));
    }
    // By then the server waits again, for what is left of the half hour.
    client.assert_waits().await;
    tokio::time::pause();
    tokio::time::advance(2 * IMAP_COMMAND_TIMEOUT).await;
    tokio::time::resume();
    client.assert_waits().await;
    assert_eq!(site.events(), []);
    tokio::time::pause();
    tokio::time::advance(IMAP_IDLE_TIMEOUT / 2 - 2 * IMAP_COMMAND_TIMEOUT).await;
    tokio::time::resume();
    assert_eq!(hear(&mut client).await, "* BYE Too late");
    assert_closed(client).await;
    assert_eq!(site.events(), [Event::TimedOut]);
}
