//! What clients change of the messages of a Mailbox, and what they are told.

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
use tabellarius_store::{DatabaseName, MailboxKey, MailboxOp, PausePoint, Store};
use tabellarius_types::actor::Origin;
use tabellarius_types::limits::{
    IMAP_COPY_MESSAGES_MAX, IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX, MAIL_OP_MESSAGES_MAX,
    MESSAGE_KEYWORDS_MAX, STORE_READ_POOL_CONNECTIONS,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const GONE: &str = "NO [EXPUNGEISSUED] Some of the messages have been deleted";
const READ_ONLY: &str = "NO [READ-ONLY] The Mailbox was opened with EXAMINE";

/// The UIDs of a Mailbox with their flags, in one line.
async fn state(site: &Site, name: &str) -> String {
    let mailbox = site.mail.mailbox(user(), name).await;
    let members = site.mail.flags(user(), mailbox).await;
    let members = members
        .iter()
        .map(|(uid, flags)| [&[uid.to_string()][..], flags].concat().join(" "));
    members.collect::<Vec<_>>().join(", ")
}

async fn uid_validity(site: &Site, name: &str) -> u32 {
    let key = MailboxKey::Name(mail_store::named(name));
    let found = site.mail.store.mailbox(user(), key).await.expect("read");
    found.expect("there").uid_validity
}

/// A site with `count` messages in INBOX, and two clients that selected it.
async fn with_two(count: usize) -> (Site, Client, Client) {
    let site = Site::open().await;
    site.mail
        .append(user(), "INBOX", &vec![&[][..]; count])
        .await;
    let (mut first, mut second) = (site.client().await, site.client().await);
    first.hear("SELECT INBOX").await;
    second.hear("SELECT INBOX").await;
    (site, first, second)
}

/// Waits until the next commit of an account stopped where it was armed to.
async fn until_a_commit_waits(store: &Store) {
    let point = PausePoint::AccountWriterCommit;
    while !store.wait_paused(point, Duration::ZERO).expect("open") {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// The origin and the client of each op on the account.
async fn ops(site: &Site) -> Vec<(i64, Option<String>)> {
    let database = DatabaseName::Account(user());
    let read = site.mail.store.read(database, |connection| {
        connection
            .prepare("SELECT origin, client FROM oplog ORDER BY seq")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    });
    read.await.expect("read")
}

#[tokio::test]
async fn a_change_of_flags_is_told_once_to_each_client_and_not_to_one_that_asks_for_silence() {
    let (_site, mut first, mut second) = with_two(3).await;
    let seen = |number| format!("* {number} FETCH (UID {number} FLAGS (\\Seen))");
    let nothing = [""; 0];
    assert_eq!(first.hear("STORE 1 +FLAGS (\\Seen)").await, [seen(1)]);
    assert_eq!(first.hear("NOOP").await, nothing);
    assert_eq!(second.hear("NOOP").await, [seen(1)]);
    // The flags are answered for those that had them too, and to nobody else.
    let told = first.hear("UID STORE 1:2 +FLAGS \\Seen").await;
    let mut sorted = told.clone();
    sorted.sort();
    assert_eq!(sorted, [seen(1), seen(2)]);
    assert_eq!(second.hear("NOOP").await, [seen(2)]);
    assert_eq!(first.hear("NOOP").await, nothing);

    let told = first.hear("STORE 3 +FLAGS.SILENT (\\Seen)").await;
    assert_eq!(told, nothing);
    assert_eq!(first.hear("NOOP").await, nothing);
    assert_eq!(second.hear("NOOP").await, [seen(3)]);

    // What another client changed is told, on the same message too.
    second.hear("STORE 2:3 +FLAGS.SILENT (\\Flagged)").await;
    let told = first.hear("STORE 3 +FLAGS.SILENT (\\Answered)").await;
    let expected = [
        "* 2 FETCH (UID 2 FLAGS (\\Flagged \\Seen))",
        "* 3 FETCH (UID 3 FLAGS (\\Flagged \\Seen))",
    ];
    assert_eq!(told, expected);
    assert_eq!(first.hear("NOOP").await, nothing);
    let expected = ["* 3 FETCH (UID 3 FLAGS (\\Answered \\Flagged \\Seen))"];
    assert_eq!(second.hear("NOOP").await, expected);
}

#[tokio::test]
async fn flags_are_added_removed_and_replaced() {
    let (site, mut client, _) = with_two(2).await;
    for (command, expected) in [
        ("STORE 1 +FLAGS.SILENT (\\Seen $Work)", "1 $seen $work, 2"),
        // The flags are the same whatever the case, and the old ones of the
        // system are no keyword.
        (
            "STORE 1:2 FLAGS.SILENT (\\DELETED $work)",
            "1 $work \\deleted, 2 $work \\deleted",
        ),
        (
            "STORE 1 -FLAGS.SILENT \\Deleted",
            "1 $work, 2 $work \\deleted",
        ),
        ("STORE 2 FLAGS.SILENT ()", "1 $work, 2"),
        ("STORE * +FLAGS.SILENT (\\Recent)", "1 $work, 2"),
        ("UID STORE 1 -FLAGS.SILENT ($WORK \\Seen)", "1, 2"),
        ("UID STORE 9 +FLAGS.SILENT (\\Seen)", "1, 2"),
    ] {
        let told = client.hear(command).await;
        // A label is made known before any message has it.
        assert!(!told.iter().any(|line| line.contains("FETCH")), "{told:?}");
        assert_eq!(state(&site, "INBOX").await, expected, "{command}");
    }
    let told = client.hear("STORE 2 FLAGS (Junk Urgent)").await;
    let last = told.last().expect("told");
    assert_eq!(last, "* 2 FETCH (UID 2 FLAGS (junk urgent))");
    let permanent = told.iter().find(|line| line.contains("PERMANENTFLAGS"));
    assert!(
        permanent.is_some_and(|line| line.contains(" urgent ")),
        "{told:?}"
    );

    for refused in [
        "STORE 3 +FLAGS (\\Seen)",
        "STORE 1 +FLAGS (a%)",
        "STORE 1 FLAGS",
        "STORE 1 (FLAGS) (x)",
        "STORE 0 FLAGS ()",
    ] {
        let answer = client.ask(refused).await;
        assert!(answer.starts_with("BAD "), "{refused}: {answer}");
    }
    let many: Vec<_> = (0..200).map(|at| format!("k{at}")).collect();
    let answer = client
        .ask(&format!("STORE 1 +FLAGS ({})", many.join(" ")))
        .await;
    assert!(answer.starts_with("NO [LIMIT] "), "{answer}");
    let long = client
        .ask(&format!("STORE 1 +FLAGS ({})", "k".repeat(300)))
        .await;
    assert!(
        long.starts_with("BAD ") || long.starts_with("NO [LIMIT]"),
        "{long}"
    );
    assert_eq!(state(&site, "INBOX").await, "1, 2 junk urgent");
}

#[tokio::test]
async fn nothing_changes_in_a_mailbox_opened_to_look_at() {
    let (site, mut client, _) = with_two(2).await;
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXAMINE INBOX").await;
    for command in [
        "STORE 2 +FLAGS (\\Seen)",
        "UID STORE 2 FLAGS.SILENT ()",
        "MOVE 2 Archive",
        "UID MOVE 2 Archive",
        "EXPUNGE",
        "UID EXPUNGE 1",
    ] {
        assert_eq!(client.ask(command).await, READ_ONLY, "{command}");
    }
    let answer = client.ask("COPY 2 Archive").await;
    assert!(answer.starts_with("OK [COPYUID "), "{answer}");
    assert_eq!(client.ask("CLOSE").await, "OK Done");
    assert_eq!(state(&site, "INBOX").await, "1 \\deleted, 2");
    assert_eq!(state(&site, "Archive").await, "1");
}

/// The numbers a client counts with stay the same in a `STORE` and a `COPY`
/// that have some.
#[tokio::test]
async fn messages_that_another_client_removed_are_told_when_the_numbers_may_change() {
    let (site, mut client, mut other) = with_two(4).await;
    other.hear("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("NOOP").await;
    assert_eq!(other.hear("EXPUNGE").await, ["* 2 EXPUNGE"]);

    let (told, answer) = client.say("STORE 2:3 +FLAGS (\\Seen)").await;
    assert_eq!(told, ["* 3 FETCH (UID 3 FLAGS (\\Seen))"]);
    assert_eq!(answer, GONE);
    let (told, answer) = client.say("STORE 2 +FLAGS.SILENT (\\Seen)").await;
    assert_eq!((told, answer.as_str()), (vec![], GONE));
    // With silence, those left are enough.
    let silent = client.ask("STORE 2:3 +FLAGS.SILENT (\\Seen)").await;
    assert_eq!(silent, "OK Done");
    let told = client.hear("UID STORE 2:4 +FLAGS (\\Flagged)").await;
    let removed = told.iter().position(|line| line == "* 2 EXPUNGE");
    assert!(removed.is_some(), "{told:?}");
    assert_eq!(
        state(&site, "INBOX").await,
        "1, 3 $flagged $seen, 4 $flagged"
    );

    // The same for those copied and moved.
    other.hear("NOOP").await;
    other.hear("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("NOOP").await;
    other.hear("EXPUNGE").await;
    let (_, answer) = client.say("COPY 2 Archive").await;
    assert_eq!(answer, GONE);
    client.hear("NOOP").await;
    assert_eq!(state(&site, "Archive").await, "");
}

/// What the client is told after its `command`, when the second message leaves
/// INBOX once the flags are changed and before they are read for the answer.
async fn told_when_the_second_leaves_before_the_answer(command: &str) -> (Vec<String>, String) {
    let (site, mut client, _) = with_two(2).await;
    let store = &site.mail.store;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let archive = site.mail.mailbox(user(), "Archive").await;
    let point = PausePoint::AccountWriterCommit;
    store.arm_pause(point).expect("open");
    client.send(command).await;
    until_a_commit_waits(store).await;

    // Nobody reads until each of these ends: the answer waits for the removal.
    let (mut held, mut releases) = (Vec::new(), Vec::new());
    for _ in 0..STORE_READ_POOL_CONNECTIONS {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (is_held, holds) = tokio::sync::oneshot::channel();
        let store = Arc::clone(store);
        held.push(tokio::spawn(async move {
            let read = store.read(DatabaseName::Account(user()), move |_| {
                is_held.send(()).expect("the test waits");
                // Until the other end is dropped.
                let _ = released.recv();
                Ok(())
            });
            read.await.expect("read");
        }));
        holds.await.expect("held");
        releases.push(release);
    }
    store.release_pause(point).expect("open");
    let leaves = MailboxOp::move_messages(inbox, archive, vec![2]);
    site.mail.act(user(), [leaves]).await;
    drop(releases);
    for held in held {
        held.await.expect("no panic");
    }

    let heard = client.told().await;
    // It was changed before it left.
    assert_eq!(state(&site, "Archive").await, "1 $seen", "{command}");
    heard
}

/// Without the flags of a message its client asked for, an `OK` would have it
/// wait for them: the answer is the one for a message that left before
/// (RFC 2180, section 4.2).
#[tokio::test]
async fn a_message_that_leaves_before_its_flags_are_told_is_not_passed_over_in_silence() {
    let first = "* 1 FETCH (UID 1 FLAGS (\\Seen))";
    for (command, expected, answer) in [
        ("STORE 1:2 +FLAGS (\\Seen)", &[first][..], GONE),
        ("STORE 2 +FLAGS (\\Seen)", &[], GONE),
        // The client is told that it left, and a UID that names no message is
        // no error (RFC 3501, section 6.4.8).
        (
            "UID STORE 1:2 +FLAGS (\\Seen)",
            &[first, "* 2 EXPUNGE"],
            "OK Done",
        ),
        // Whoever wants silence waits for no flags.
        ("STORE 1:2 +FLAGS.SILENT (\\Seen)", &[], "OK Done"),
        ("STORE 2 +FLAGS.SILENT (\\Seen)", &[], "OK Done"),
    ] {
        let (told, answered) = told_when_the_second_leaves_before_the_answer(command).await;
        assert_eq!(told, expected, "{command}");
        assert_eq!(answered, answer, "{command}");
    }
    // The MODSEQs a condition asks for are waited for as the flags are. The
    // first one of a session has it told the one of the Mailbox too.
    let conditional = "STORE 1:2 (UNCHANGEDSINCE 1000) +FLAGS (\\Seen)";
    let (told, answer) = told_when_the_second_leaves_before_the_answer(conditional).await;
    let given: Vec<_> = told.iter().filter(|line| line.contains("FETCH")).collect();
    assert_eq!(given.len(), 1, "{told:?}");
    let expected = "* 1 FETCH (UID 1 FLAGS (\\Seen) MODSEQ (";
    assert!(given[0].starts_with(expected), "{told:?}");
    assert_eq!(answer, GONE);
}

#[tokio::test]
async fn a_copy_and_a_move_say_the_uids_there() {
    let (site, mut client, mut other) = with_two(4).await;
    client
        .hear("STORE 2 +FLAGS.SILENT (\\Seen \\Deleted work)")
        .await;
    other.hear("NOOP").await;
    site.mail.append(user(), "Archive", &[&[], &[]]).await;
    let there = uid_validity(&site, "Archive").await;
    let here = uid_validity(&site, "INBOX").await;
    let copied = client.ask("COPY 2:3 Archive").await;
    assert_eq!(copied, format!("OK [COPYUID {there} 2:3 3:4] Copied"));
    let flags = state(&site, "Archive").await;
    assert!(flags.starts_with("1, 2, 3 $seen"), "{flags}");
    assert!(flags.contains("work"), "{flags}");

    // A Mailbox has a message once: a copy where it is already says which one
    // it is.
    let again = client.ask("UID COPY 3 Archive").await;
    assert_eq!(again, format!("OK [COPYUID {there} 3 4] Copied"));
    let own = client.ask("COPY 1 INBOX").await;
    assert_eq!(own, format!("OK [COPYUID {here} 1 1] Copied"));
    assert_eq!(state(&site, "Archive").await, flags);

    // None of these exists by UID, which is no error.
    assert_eq!(client.ask("UID COPY 50:60 Archive").await, "OK Done");
    assert_eq!(client.ask("UID MOVE 50:60 Archive").await, "OK Done");
    let try_create = "NO [TRYCREATE] There is no such Mailbox; create it first";
    for command in ["COPY 1 Nowhere", "MOVE 1 Nowhere", "UID COPY 1 a//b"] {
        assert_eq!(client.ask(command).await, try_create, "{command}");
    }
    let answer = client.ask("COPY 9 Archive").await;
    assert_eq!(answer, "BAD There is no such message");

    let junk = uid_validity(&site, "Junk").await;
    let (told, answer) = client.say("MOVE 1,3 Junk").await;
    let expected = [
        format!("* OK [COPYUID {junk} 1,3 1:2] Moved"),
        "* 3 EXPUNGE".to_owned(),
        "* 1 EXPUNGE".to_owned(),
    ];
    assert_eq!(told, expected);
    assert_eq!(answer, "OK Done");
    let heard = other.hear("NOOP").await;
    assert_eq!(heard, ["* 3 EXPUNGE", "* 1 EXPUNGE"]);
    let left = state(&site, "INBOX").await;
    let left: Vec<_> = left.split(", ").map(|one| one.split(' ').next()).collect();
    assert_eq!(left, [Some("2"), Some("4")]);

    // Moved to where it is, a message gets a new UID (RFC 6851, section 3.3).
    let (told, answer) = client.say("UID MOVE 2 INBOX").await;
    let expected = [
        format!("* OK [COPYUID {here} 2 5] Moved"),
        "* 1 EXPUNGE".to_owned(),
        "* 2 EXISTS".to_owned(),
    ];
    assert_eq!((&told[..], answer.as_str()), (&expected[..], "OK Done"));
}

#[tokio::test]
async fn expunging_removes_what_is_marked_and_only_that() {
    let (site, mut client, mut other) = with_two(6).await;
    client.hear("STORE 1,3,5:6 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("NOOP").await;
    // Two is not marked.
    let told = client.hear("UID EXPUNGE 1:3").await;
    assert_eq!(told, ["* 3 EXPUNGE", "* 1 EXPUNGE"]);
    assert_eq!(other.hear("NOOP").await, ["* 3 EXPUNGE", "* 1 EXPUNGE"]);
    assert_eq!(client.hear("UID EXPUNGE *").await, ["* 4 EXPUNGE"]);
    assert_eq!(client.hear("EXPUNGE").await, ["* 3 EXPUNGE"]);
    assert_eq!(client.hear("EXPUNGE").await, [""; 0]);
    assert_eq!(state(&site, "INBOX").await, "2, 4");
}

#[tokio::test]
async fn only_close_removes_what_is_marked_when_a_mailbox_is_left() {
    let (site, mut client, mut other) = with_two(2).await;
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    for leave in ["UNSELECT", "SELECT Sent", "SELECT Nowhere", "EXAMINE Sent"] {
        client.say(leave).await;
        assert_eq!(state(&site, "INBOX").await, "1 \\deleted, 2", "{leave}");
        client.hear("SELECT INBOX").await;
    }
    other.hear("NOOP").await;
    assert_eq!(client.ask("CLOSE").await, "OK Done");
    assert_eq!(state(&site, "INBOX").await, "2");
    assert_eq!(other.hear("NOOP").await, ["* 1 EXPUNGE"]);
}

/// `*` is the last message there is, not the last one the client knows: with
/// that, `5:*` would name the messages below 5.
#[tokio::test]
async fn a_range_never_reaches_below_the_uid_it_starts_at() {
    for told in [0, 1] {
        for (command, expected) in [
            ("UID EXPUNGE 5:*", "1, 2 \\deleted, 3, 4, 5"),
            ("UID EXPUNGE 9:*", "1, 2 \\deleted, 3, 4, 5"),
            ("UID EXPUNGE 2:*", "1, 3, 4, 5"),
            ("UID STORE 5:* +FLAGS (\\Seen)", "1, 2 \\deleted, 3, 4, 5"),
            ("UID MOVE 5:* Archive", "1, 2 \\deleted, 3, 4, 5"),
            ("UID COPY 5:* Archive", "1, 2 \\deleted, 3, 4, 5"),
            ("UID FETCH 5:* (BODY[])", "1, 2 \\deleted, 3, 4, 5"),
        ] {
            let site = Site::open().await;
            if told > 0 {
                site.mail.append(user(), "INBOX", &[&[]]).await;
            }
            let mut client = site.client().await;
            client.hear("SELECT INBOX").await;
            let later = vec![&[][..]; 5 - told];
            site.mail.append(user(), "INBOX", &later).await;
            let mut other = site.client().await;
            other.hear("SELECT INBOX").await;
            other.hear("UID STORE 2 +FLAGS (\\Deleted)").await;
            let heard = client.hear(command).await;
            assert_eq!(state(&site, "INBOX").await, expected, "{told}: {command}");
            assert_eq!(state(&site, "Archive").await, "", "{told}: {command}");
            let is_given = |line: &String| line.contains("BODY[]");
            assert!(!heard.iter().any(is_given), "{told}: {heard:?}");
        }
    }
}

/// The change of another client is committed after this one looked for some,
/// and before its own.
#[tokio::test]
async fn silence_hides_no_change_of_another_client() {
    let (site, mut client, mut other) = with_two(1).await;
    let store = &site.mail.store;
    let point = PausePoint::AccountWriterCommit;
    store.arm_pause(point).expect("open");
    other.send("STORE 1 +FLAGS.SILENT (theirs)").await;
    until_a_commit_waits(store).await;
    client.send("STORE 1 +FLAGS.SILENT (mine)").await;
    client.assert_waits().await;
    store.release_pause(point).expect("open");
    let (told, answer) = client.told().await;
    assert_eq!(answer, "OK Done");
    let expected = "* 1 FETCH (UID 1 FLAGS (mine theirs))";
    assert_eq!(told.last().map(String::as_str), Some(expected), "{told:?}");
    let (_, answer) = other.told().await;
    assert_eq!(answer, "OK Done");
}

/// One that would take what is left waits, whosever it is.
#[tokio::test]
async fn the_changes_of_all_the_sessions_share_their_memory() {
    let mail = MailStore::open(&[USER, USER + 1]).await;
    let stage = Arc::new(Stage::over(mail.kept()));
    let mut clients = Vec::new();
    for number in [USER, USER + 1] {
        mail.append(account(number), "INBOX", &[&[][..]; 200]).await;
        let mut client = Client::connect(&stage, number).await;
        client.hear("SELECT INBOX").await;
        clients.push(client);
    }
    let words: Vec<_> = (0..MESSAGE_KEYWORDS_MAX)
        .map(|at| format!("k{at}"))
        .collect();
    let words = words.join(" ");
    let point = PausePoint::AccountWriterCommit;
    mail.store.arm_pause(point).expect("open");
    clients[0]
        .send(&format!("STORE 1:* FLAGS.SILENT ({words})"))
        .await;
    until_a_commit_waits(&mail.store).await;
    // Its account has a writer of its own.
    clients[1]
        .send(&format!("STORE 1 FLAGS.SILENT ({words})"))
        .await;
    clients[1].assert_waits().await;
    // The marks of what is read count too.
    let mut reading = Client::connect(&stage, USER + 1).await;
    reading.hear("SELECT INBOX").await;
    reading.send("FETCH 1:* BODY[]").await;
    reading.assert_waits().await;
    mail.store.release_pause(point).expect("open");
    for client in clients.iter_mut().chain([&mut reading]) {
        let (_, answer) = client.told().await;
        assert_eq!(answer, "OK Done");
    }
}

/// What a change holds is given back before its client is told of it, who may
/// never read.
#[tokio::test]
async fn whoever_does_not_read_what_it_changed_holds_no_memory_of_the_changes() {
    let mail = MailStore::open(&[USER, USER + 1]).await;
    let stage = Arc::new(Stage::over(mail.kept()));
    for number in [USER, USER + 1] {
        mail.append(account(number), "INBOX", &[&[][..]; 200]).await;
    }
    let words: Vec<_> = (0..MESSAGE_KEYWORDS_MAX)
        .map(|at| format!("k{at}"))
        .collect();
    // One takes nearly all there is, and its answer does not fit in the stream.
    let command = format!("STORE 1:* FLAGS ({})", words.join(" "));
    let mut silent = Client::connect(&stage, USER).await;
    silent.hear("SELECT INBOX").await;
    silent.send(&command).await;
    // The answer to it began, and stays where it is.
    let first = silent.stream.read_u8().await.expect("read");
    silent.unread.push(first);
    let mut other = Client::connect(&stage, USER + 1).await;
    other.hear("SELECT INBOX").await;
    let served = tokio::time::timeout(Duration::from_secs(30), other.say(&command)).await;
    let (_, answer) = served.expect("nobody holds it up");
    assert_eq!(answer, "OK Done");
    let (_, answer) = silent.told().await;
    assert_eq!(answer, "OK Done");
}

/// An op with fewer messages than it may have is taken for a whole removal
/// (AD-7).
#[tokio::test]
async fn a_removal_fills_every_op_but_the_last() {
    let site = Site::open().await;
    let half = MAIL_OP_MESSAGES_MAX / 2;
    site.mail.fill(user(), "Archive", 6 * half as u64).await;
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    client.hear("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    let before = ops(&site).await.len();
    // Half of what is read at a time.
    let named: Vec<_> = [0, 2, 4]
        .iter()
        .map(|at| format!("{}:{}", at * half + 1, (at + 1) * half))
        .collect();
    let told = client
        .hear(&format!("UID EXPUNGE {}", named.join(",")))
        .await;
    assert_eq!(told.len(), 3 * half);
    assert_eq!(ops(&site).await.len() - before, 2);
}

#[tokio::test]
async fn a_removal_stops_with_the_server_or_the_sign_in() {
    for command in ["EXPUNGE", "UID EXPUNGE 1:*", "CLOSE"] {
        for is_stop in [true, false] {
            let site = Site::open().await;
            let store = &site.mail.store;
            let count = 3 * MAIL_OP_MESSAGES_MAX;
            site.mail.fill(user(), "Archive", count as u64).await;
            let mut client = site.client().await;
            client.hear("SELECT Archive").await;
            client.hear("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
            let point = PausePoint::AccountWriterCommit;
            store.arm_pause(point).expect("open");
            client.send(command).await;
            until_a_commit_waits(store).await;
            if is_stop {
                site.stage.goodbye.cancel();
            } else {
                site.stage.accounts.grants.lock().unwrap()[0].cancel();
            }
            store.release_pause(point).expect("open");
            let mut heard = String::new();
            let read = client.stream.read_to_string(&mut heard).await;
            read.expect("read");
            assert!(!heard.contains("t OK"), "{command}: {heard}");
            client.session.await.expect("no panic");
            let archive = site.mail.mailbox(user(), "Archive").await;
            let left = site.mail.flags(user(), archive).await.len();
            assert_eq!(left, count - MAIL_OP_MESSAGES_MAX, "{command}");
        }
    }
}

/// `CLOSE` has no answer for that: the Mailbox is closed all the same.
#[tokio::test]
async fn a_removal_that_is_refused_is_said_so() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[], &[]]).await;
    // No message fits in Trash any more.
    let sql = format!(
        "UPDATE mailboxes SET uid_next = {} WHERE role = 'trash'",
        u32::MAX
    );
    let database = DatabaseName::Account(user());
    site.mail.store.tamper(database, sql).await.expect("set");
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    client.hear("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    for command in ["EXPUNGE", "UID EXPUNGE 1:*"] {
        let answer = client.ask(command).await;
        assert!(answer.starts_with("NO [LIMIT] "), "{command}: {answer}");
    }
    let told = client.hear("CLOSE").await;
    assert!(
        matches!(&told[..], [line] if line.starts_with("* NO [LIMIT] ")),
        "{told:?}"
    );
    let closed = client.ask("CHECK").await;
    assert!(!closed.starts_with("NO"), "{closed}");
    let after = client.ask("FETCH 1 FLAGS").await;
    assert!(!after.starts_with("OK"), "{after}");
    assert_eq!(state(&site, "INBOX").await, "1 \\deleted, 2 \\deleted");
}

/// Messages past what one commit takes, and an answer past what a session
/// has room for.
#[tokio::test]
async fn a_change_of_many_messages_is_made_a_slice_at_a_time() {
    let site = Site::open().await;
    let count = 2 * MAIL_OP_MESSAGES_MAX as u64 + 5;
    site.mail.fill(user(), "Archive", count).await;
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    let before = ops(&site).await;
    let told = client.hear("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(told, [""; 0]);
    let after = ops(&site).await;
    assert_eq!(after.len(), before.len() + 3);
    let told = client.hear("STORE 1:* +FLAGS (\\Seen)").await;
    assert_eq!(told.len() as u64, count);

    let there = uid_validity(&site, "Junk").await;
    let answer = client.ask("COPY 1:* Junk").await;
    let whole = format!("OK [COPYUID {there} 1:{count} 1:{count}] Copied");
    assert_eq!(answer, whole);
    let told = client.hear("MOVE 1:* Junk").await;
    let codes = told.iter().filter(|line| line.contains("COPYUID")).count();
    assert_eq!(codes, 3);
    assert_eq!(told.len() as u64, 3 + count);
    client.hear("SELECT Junk").await;
    client.hear("STORE 1:* +FLAGS.SILENT (\\Deleted)").await;
    let told = client.hear("EXPUNGE").await;
    assert_eq!(told.len() as u64, count);
    assert_eq!(state(&site, "Junk").await, "");
}

/// The flags of messages that had them already are read while they are told,
/// so a client that reads slowly may be told of what came since.
#[tokio::test]
async fn a_keyword_that_comes_during_an_answer_is_listed_before_it_is_used() {
    let site = Site::open().await;
    let count = MAIL_OP_MESSAGES_MAX as u64;
    site.mail.fill(user(), "Archive", count).await;
    let (mut slow, mut other) = (site.client().await, site.client().await);
    slow.hear("SELECT Archive").await;
    slow.hear("STORE 1:* +FLAGS.SILENT (\\Seen)").await;
    other.hear("SELECT Archive").await;

    let command = b"t STORE 1:* +FLAGS (\\Seen)\r\n";
    slow.stream.write_all(command).await.expect("sent");
    let first = slow.response().await;
    assert_eq!(first, "* 1 FETCH (UID 1 FLAGS (\\Seen))");
    other
        .hear(&format!("STORE {count} +FLAGS.SILENT (late)"))
        .await;
    let (told, answer) = slow.told().await;
    assert_eq!(answer, "OK Done");
    let listed = told
        .iter()
        .position(|line| line.starts_with("* FLAGS (") && line.contains("late"));
    let used = told
        .iter()
        .position(|line| line.contains("FETCH") && line.contains("late"));
    assert!(used.is_some(), "{:?}", told.last());
    assert!(listed.is_some() && listed < used, "{listed:?} {used:?}");
}

#[tokio::test]
async fn a_copy_is_done_whole_or_refused() {
    let site = Site::open().await;
    let count = IMAP_COPY_MESSAGES_MAX as u64 + 1;
    site.mail.fill(user(), "Archive", count).await;
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    let answer = client.ask("COPY 1:* Junk").await;
    assert!(answer.starts_with("NO [LIMIT] "), "{answer}");
    assert_eq!(state(&site, "Junk").await, "");
    // One in two, so that no range is shorter than its messages.
    client.hear("UID STORE 1 +FLAGS.SILENT (\\Seen)").await;
    let odd: Vec<_> = (1..=1_500).map(|at| (2 * at).to_string()).collect();
    let answer = client.ask(&format!("COPY {} Junk", odd.join(","))).await;
    let there = uid_validity(&site, "Junk").await;
    let whole = format!("OK [COPYUID {there} {} 1:1500] Copied", odd.join(","));
    assert_eq!(answer, whole);
}

/// Its answer takes the room of two long commands.
#[tokio::test]
async fn a_large_copy_waits_for_the_room_of_its_answer() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 5_000).await;
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    let mut holding = Vec::new();
    let length = 9_000;
    for _ in 1..IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX {
        let mut other = site.client().await;
        other.send(&format!("SELECT {{{length}}}")).await;
        assert_eq!(other.response().await, "+ Go on");
        holding.push(other);
    }
    // The answer alone would come late: the copy takes a while.
    let (store, point) = (&site.mail.store, PausePoint::AccountWriterCommit);
    store.arm_pause(point).expect("open");
    client.send("COPY 1:* Junk").await;
    client.assert_waits().await;
    let has_begun = store.wait_paused(point, Duration::ZERO).expect("open");
    assert!(!has_begun, "it does not wait");
    store.release_pause(point).expect("open");
    let mut other = holding.pop().expect("one");
    let rest = "x".repeat(length) + "\r\n";
    other.stream.write_all(rest.as_bytes()).await.expect("sent");
    let (_, answer) = client.told().await;
    assert!(answer.starts_with("OK [COPYUID "), "{answer}");
}

/// The answer to the first one, not sent yet, has room the other session
/// waits for.
#[tokio::test]
async fn copies_sent_ahead_do_not_wait_for_each_other() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 5_000).await;
    let (mut first, mut second) = (site.client().await, site.client().await);
    for client in [&mut first, &mut second] {
        client.hear("SELECT Archive").await;
    }
    for client in [&mut first, &mut second] {
        client.send("COPY 1:* Junk\r\nt COPY 1:* Sent").await;
    }
    let both = async {
        let of = async |client: &mut Client| [client.told().await.1, client.told().await.1];
        tokio::join!(of(&mut first), of(&mut second))
    };
    let soon = Duration::from_secs(30);
    let (first, second) = tokio::time::timeout(soon, both).await.expect("no wait");
    for answer in first.iter().chain(&second) {
        assert!(answer.starts_with("OK [COPYUID "), "{answer:.60}");
    }
}

/// What was committed stays, and nothing more is once the session is over.
#[tokio::test]
async fn a_change_of_many_messages_stops_with_the_server_or_the_sign_in() {
    for is_stop in [true, false] {
        let site = Site::open().await;
        let count = 20 * MAIL_OP_MESSAGES_MAX as u64;
        site.mail.fill(user(), "Archive", count).await;
        let mut client = site.client().await;
        client.hear("SELECT Archive").await;
        let before = ops(&site).await;
        client
            .stream
            .write_all(b"t STORE 1:* +FLAGS.SILENT (\\Seen)\r\n")
            .await
            .expect("sent");
        while ops(&site).await == before {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let expected = if is_stop {
            site.stage.goodbye.cancel();
            "* BYE "
        } else {
            site.stage.accounts.grants.lock().unwrap()[0].cancel();
            "* BYE This sign-in was taken back"
        };
        let mut heard = String::new();
        client
            .stream
            .read_to_string(&mut heard)
            .await
            .expect("read");
        assert!(heard.starts_with(expected), "{heard}");
        assert!(!heard.contains("t OK"), "{heard}");
        client.session.await.expect("no panic");
        let archive = site.mail.mailbox(user(), "Archive").await;
        let flags = site.mail.flags(user(), archive).await;
        let seen = flags.iter().filter(|(_, flags)| !flags.is_empty()).count();
        assert!(seen > 0 && (seen as u64) < count, "{seen}");
        assert_eq!(seen % MAIL_OP_MESSAGES_MAX, 0, "whole slices");
    }
}

#[tokio::test]
async fn a_mailbox_that_is_gone_is_said_so_whatever_the_change() {
    let site = Site::open().await;
    let (mut client, mut other) = (site.client().await, site.client().await);
    for command in [
        "STORE 1 +FLAGS (\\Seen)",
        "STORE 1 FLAGS.SILENT ()",
        "COPY 1 Archive",
        "MOVE 1 Archive",
        "EXPUNGE",
    ] {
        other.hear("CREATE Work").await;
        site.mail.append(user(), "Work", &[&[]]).await;
        client.hear("SELECT Work").await;
        other.hear("DELETE Work").await;
        let (told, answer) = client.say(command).await;
        let gone = "NO [NONEXISTENT] The selected Mailbox was deleted";
        assert!(
            answer == gone
                || told
                    .iter()
                    .any(|line| line.contains("The selected Mailbox")),
            "{command}: {told:?} {answer}"
        );
        let after = client.ask("CHECK").await;
        assert!(!after.starts_with("OK"), "{command}: {after}");
    }
}

#[tokio::test]
async fn each_change_is_made_as_the_user_with_the_client_as_it_named_itself() {
    let (site, mut client, _) = with_two(2).await;
    client.hear("ID (\"name\" \"Letters\")").await;
    client.hear("STORE 1 +FLAGS.SILENT (\\Seen)").await;
    client.hear("COPY 1 Junk").await;
    client.hear("MOVE 1 Sent").await;
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    client.append("APPEND INBOX", b"Subject: x\r\n\r\n").await;
    let ops = ops(&site).await;
    let made = &ops[ops.len() - 6..];
    for (origin, client) in made {
        assert_eq!(*origin, i64::from(Origin::User.code()));
        assert_eq!(client.as_deref(), Some("Letters"));
    }
}
