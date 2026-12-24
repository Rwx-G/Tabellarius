//! CONDSTORE and QRESYNC (RFC 7162): what a client asks of the MODSEQs, and
//! what it is told of them. `resync_model` has the clients that trust them.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::sync::Arc;
use std::time::Duration;

use client::{Client, Site, USER, user};
use grammar::end_of_response;
use mail_store::{MailStore, account, named};
use support::Stage;
use tabellarius_imap::Event;
use tabellarius_store::{DatabaseName, FlagAction, Mailbox, MailboxKey, MailboxOp, PausePoint};
use tabellarius_types::id::AllocatedId;
use tabellarius_types::limits::{
    IMAP_ANSWER_RANGES_MAX, IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX, IMAP_REMOVALS_HELD_MAX,
    IMAP_SESSIONS_PER_ACCOUNT_MAX, IMAP_SET_RANGES_MAX, MAIL_OP_MESSAGES_MAX,
    MAIL_PAGE_MESSAGES_MAX, MAIL_SLICE_ROWS_MAX, SESSION_WRITE_BUFFER_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NOTHING: [&str; 0] = [];
/// Long after every record of these tests, for the prune.
const LATER_UNIX_MS: i64 = 4_102_444_800_000;

async fn inbox(site: &Site) -> Mailbox {
    let key = MailboxKey::Name(named("INBOX"));
    let found = site.mail.store.mailbox(user(), key).await.expect("read");
    found.expect("there")
}

/// The MODSEQ of INBOX now.
async fn modseq(site: &Site) -> u64 {
    inbox(site).await.highest_modseq
}

async fn flag(site: &Site, uids: &[u32], word: &str) -> u64 {
    let id = inbox(site).await.id;
    let change = (FlagAction::Add, &[word][..], false);
    site.mail.flag(user(), id, uids, change).await;
    modseq(site).await
}

async fn remove(site: &Site, uids: &[u32]) -> u64 {
    let id = inbox(site).await.id;
    let op = MailboxOp::remove_messages(id, uids.to_vec());
    site.mail.act(user(), [op]).await;
    modseq(site).await
}

fn up_to(modseq: u64) -> String {
    format!("* OK [HIGHESTMODSEQ {modseq}] Told up to there")
}

/// A site with `count` messages in INBOX.
async fn with(count: usize) -> Site {
    let site = Site::open().await;
    site.mail
        .append(user(), "INBOX", &vec![&[][..]; count])
        .await;
    site
}

async fn with_qresync(site: &Site) -> Client {
    let mut client = site.client().await;
    let told = client.hear("ENABLE QRESYNC").await;
    assert_eq!(told, ["* ENABLED QRESYNC"]);
    client
}

/// What is told of INBOX to a client that comes back with `known`, after what
/// every selection tells.
async fn told_since(site: &Site, known: &str) -> Vec<String> {
    let mut client = with_qresync(site).await;
    let uid_validity = inbox(site).await.uid_validity;
    let command = format!("SELECT INBOX (QRESYNC ({uid_validity} {known}))");
    let told = client.hear(&command).await;
    let start = told.iter().position(|line| line.contains("[UIDNEXT "));
    let told = told[start.expect("told") + 1..].to_vec();
    client.leave().await;
    told
}

/// The ranges a `VANISHED` of `line` has.
fn ranges(line: &str) -> Vec<(u32, u32)> {
    let (_, uids) = line.rsplit_once(' ').expect("UIDs");
    let ranges = uids.split(',').map(|range| {
        let (first, last) = range.split_once(':').unwrap_or((range, range));
        (first.parse().expect("a UID"), last.parse().expect("a UID"))
    });
    ranges.collect()
}

#[tokio::test]
async fn any_command_that_uses_the_modseqs_enables_them() {
    for (command, others) in [
        ("ENABLE CONDSTORE", 1),
        ("ENABLE X-OTHER QRESYNC", 1),
        ("STATUS INBOX (HIGHESTMODSEQ)", 1),
        ("LIST \"\" INBOX RETURN (STATUS (HIGHESTMODSEQ))", 2),
        ("FETCH 1 (MODSEQ)", 1),
        ("FETCH 1 (UID) (CHANGEDSINCE 1)", 1),
        ("UID STORE 9 (UNCHANGEDSINCE 1) +FLAGS (\\Seen)", 0),
        ("SEARCH NOT MODSEQ 1", 1),
        ("UID SEARCH RETURN (SAVE) OR SEEN MODSEQ 1", 0),
        ("SORT (ARRIVAL) UTF-8 MODSEQ 1", 1),
        ("UID THREAD REFERENCES UTF-8 NOT MODSEQ 1", 1),
    ] {
        let site = with(2).await;
        let mut client = site.reader(USER).await;
        flag(&site, &[1], "$seen").await;
        let told = client.hear("NOOP").await;
        assert_eq!(told, ["* 1 FETCH (UID 1 FLAGS (\\Seen))"]);
        // The first one tells where the client is.
        let mut told = client.hear(command).await;
        assert_eq!(told.pop(), Some(up_to(modseq(&site).await)), "{command}");
        assert_eq!(told.len(), others, "{command}: {told:?}");
        let now = flag(&site, &[2], "$seen").await;
        let changed = format!("* 2 FETCH (UID 2 FLAGS (\\Seen) MODSEQ ({now}))");
        assert_eq!(client.hear("NOOP").await, [changed], "{command}");
        // The FLAGS it asks for have it too.
        let told = client.hear("FETCH 2 FLAGS").await;
        assert_eq!(told, [format!("* 2 FETCH (FLAGS (\\Seen) MODSEQ ({now}))")]);
    }
    let site = with(1).await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX (CONDSTORE)").await;
    let now = flag(&site, &[1], "$seen").await;
    let changed = format!("* 1 FETCH (UID 1 FLAGS (\\Seen) MODSEQ ({now}))");
    assert_eq!(client.hear("NOOP").await, [changed]);
}

#[tokio::test]
async fn qresync_is_for_who_enabled_it() {
    let site = with(1).await;
    let mut client = site.reader(USER).await;
    client.hear("ENABLE CONDSTORE").await;
    for command in [
        "SELECT INBOX (QRESYNC (1 1))",
        "UID FETCH 1 FLAGS (CHANGEDSINCE 1 VANISHED)",
    ] {
        assert_eq!(client.ask(command).await, "BAD Enable QRESYNC first");
    }
    // Nothing was closed for it.
    client.hear("CHECK").await;
    client.hear("ENABLE QRESYNC").await;
    for command in [
        "SELECT INBOX (QRESYNC (1 0))",
        "SELECT INBOX (QRESYNC (1 1 *))",
        "FETCH 1 FLAGS (CHANGEDSINCE 1 VANISHED)",
        "UID FETCH 1 FLAGS (VANISHED)",
    ] {
        assert_eq!(client.ask(command).await, "BAD Invalid arguments");
    }
}

#[tokio::test]
async fn a_change_with_a_condition_leaves_what_changed_since() {
    let site = with(5).await;
    let known = modseq(&site).await;
    let mut client = site.reader(USER).await;
    client.hear("ENABLE CONDSTORE").await;
    let theirs = flag(&site, &[2, 3, 5], "$answered").await;
    let command = format!("STORE 1:5 (UNCHANGEDSINCE {known}) +FLAGS (\\Seen)");
    let (told, answer) = client.say(&command).await;
    let why = "Some of the messages were not changed";
    assert_eq!(answer, format!("OK [MODIFIED 2:3,5] {why}"));
    let now = modseq(&site).await;
    let mut told: Vec<_> = told.iter().filter(|line| line.contains("FETCH")).collect();
    told.sort();
    let line = |number, flags: &str, modseq| {
        format!("* {number} FETCH (UID {number} FLAGS ({flags}) MODSEQ ({modseq}))")
    };
    let expected = [
        line(1, "\\Seen", now),
        line(2, "\\Answered", theirs),
        line(3, "\\Answered", theirs),
        line(4, "\\Seen", now),
        line(5, "\\Answered", theirs),
    ];
    assert_eq!(told, expected.iter().collect::<Vec<_>>());

    // The MODSEQs are told whatever the silence, and flags of what was left.
    remove(&site, &[1]).await;
    client.hear("NOOP").await;
    let command = format!("UID STORE 2:5 (UNCHANGEDSINCE {theirs}) +FLAGS.SILENT (\\Flagged)");
    let (told, answer) = client.say(&command).await;
    assert_eq!(answer, format!("OK [MODIFIED 4] {why}"));
    let after = modseq(&site).await;
    let mut told: Vec<_> = told.iter().filter(|line| line.contains("FETCH")).collect();
    told.sort();
    let silent = |number| format!("* {} FETCH (UID {number} MODSEQ ({after}))", number - 1);
    let left = format!("* 3 FETCH (UID 4 FLAGS (\\Seen) MODSEQ ({now}))");
    let expected = [silent(2), silent(3), left, silent(5)];
    assert_eq!(told, expected.iter().collect::<Vec<_>>());
    assert_eq!(client.hear("NOOP").await, NOTHING);

    // One that had the flags is told too, and nothing has a MODSEQ of 0.
    let command = format!("UID STORE 2 (UNCHANGEDSINCE {after}) +FLAGS.SILENT (\\Flagged)");
    assert_eq!(client.hear(&command).await, [silent(2)]);
    let (_, answer) = client
        .say("STORE 1:* (UNCHANGEDSINCE 0) FLAGS.SILENT ()")
        .await;
    assert_eq!(answer, format!("OK [MODIFIED 1:4] {why}"));
    assert_eq!(modseq(&site).await, after);
    // Without a condition, silence is about the flags.
    let told = client.hear("STORE 1 +FLAGS.SILENT (\\Draft)").await;
    let now = modseq(&site).await;
    assert_eq!(told, [format!("* 1 FETCH (UID 2 MODSEQ ({now}))")]);

    // Those that left are no reason to forget the others.
    remove(&site, &[3]).await;
    let command = format!("STORE 1:2 (UNCHANGEDSINCE {theirs}) +FLAGS (\\Seen)");
    let (_, answer) = client.say(&command).await;
    let expected = format!("NO [MODIFIED 1] {why}, or have been deleted");
    assert_eq!(answer, expected);
}

/// It is judged where the change is made.
#[tokio::test]
async fn a_change_committed_after_the_command_is_not_overwritten() {
    let site = with(1).await;
    let known = modseq(&site).await;
    let (mut client, mut other) = (site.reader(USER).await, site.reader(USER).await);
    let store = &site.mail.store;
    let point = PausePoint::AccountWriterCommit;
    store.arm_pause(point).expect("open");
    other.send("STORE 1 FLAGS (theirs)").await;
    while !store.wait_paused(point, Duration::ZERO).expect("open") {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let command = format!("STORE 1 (UNCHANGEDSINCE {known}) FLAGS.SILENT (mine)");
    client.send(&command).await;
    client.assert_waits().await;
    store.release_pause(point).expect("open");
    let (told, answer) = client.told().await;
    assert!(answer.starts_with("OK [MODIFIED 1]"), "{answer}");
    assert!(told.iter().any(|line| line.contains("FLAGS (theirs)")));
    let flags = site.mail.flags(user(), inbox(&site).await.id).await;
    assert_eq!(flags, [(1, vec!["theirs".to_owned()])]);
}

/// Every second message changed: the list has as many ranges as may be, and
/// then the rest that nobody tried.
#[tokio::test]
async fn what_was_modified_is_told_over_several_slices_and_never_without_end() {
    let site = Site::open().await;
    let count = 8 * IMAP_ANSWER_RANGES_MAX as u32;
    site.mail.fill(user(), "INBOX", u64::from(count)).await;
    let mut client = site.reader(USER).await;
    let known = modseq(&site).await;
    // Few, over the whole.
    let some: Vec<u32> = (1..=count).step_by(100).collect();
    flag(&site, &some, "$answered").await;
    let command = format!("UID STORE 1:* (UNCHANGEDSINCE {known}) +FLAGS.SILENT (\\Seen)");
    let (_, answer) = client.say(&command).await;
    let list = answer.strip_prefix("OK [MODIFIED ").expect("modified");
    let (list, _) = list.split_once(']').expect("whole");
    let modified: Vec<u32> = list
        .split(',')
        .map(|uid| uid.parse().expect("one alone"))
        .collect();
    assert_eq!(modified, some);
    client.hear("STORE 1:* -FLAGS.SILENT (\\Seen)").await;

    let known = modseq(&site).await;
    let half: Vec<u32> = (1..=count).step_by(2).collect();
    for uids in half.chunks(1_000) {
        flag(&site, uids, "$flagged").await;
    }
    let command = format!("STORE 1:* (UNCHANGEDSINCE {known}) +FLAGS.SILENT (\\Seen)");
    let (_, answer) = client.say(&command).await;
    let list = answer.strip_prefix("OK [MODIFIED ").expect("modified");
    let (list, _) = list.split_once(']').expect("whole");
    let (each, rest) = list.rsplit_once(',').expect("several");
    let each: Vec<u32> = each
        .split(',')
        .map(|uid| uid.parse().expect("one alone"))
        .collect();
    let tried = 2 * each.len() as u32;
    assert_eq!(each, half[..each.len()]);
    assert!(each.len() < 2 * IMAP_ANSWER_RANGES_MAX, "{}", each.len());
    assert_eq!(rest, format!("{}:{count}", tried + 1));
    let flags = site.mail.flags(user(), inbox(&site).await.id).await;
    let seen = flags
        .iter()
        .filter(|(_, flags)| flags.contains(&"$seen".to_owned()));
    let expected: Vec<u32> = (2..=tried).step_by(2).collect();
    assert_eq!(seen.map(|(uid, _)| *uid).collect::<Vec<_>>(), expected);
}

/// What is not sent yet has the memory of a long command, and its place.
#[tokio::test]
async fn a_long_list_of_what_was_modified_keeps_its_place_until_it_is_sent() {
    let site = Site::open().await;
    let count = 6_000;
    site.mail.fill(user(), "INBOX", count).await;
    let known = modseq(&site).await;
    let all: Vec<u32> = (1..=count as u32).collect();
    for uids in all.chunks(MAIL_OP_MESSAGES_MAX) {
        flag(&site, uids, "$flagged").await;
    }
    let mut client = site.reader(USER).await;
    let mut others = Vec::new();
    for _ in 0..IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX {
        others.push(site.client().await);
    }
    // Every second one, so that no two of them are one range.
    let odd: Vec<_> = (1..=count).step_by(2).map(|uid| uid.to_string()).collect();
    let odd = odd.join(",");
    let store = format!("UID STORE {odd} (UNCHANGEDSINCE {known}) +FLAGS.SILENT (\\Seen)");
    client.send(&store).await;
    // Up to the answer, whose end does not fit in the stream.
    while !client.unread.starts_with(b"t ") {
        if end_of_response(&client.unread).is_some() {
            client.response().await;
        } else {
            let read = client.stream.read_buf(&mut client.unread).await;
            assert!(read.expect("read") > 0);
        }
    }
    let long = "SELECT {9000}";
    let mut last = others.pop().expect("one");
    for other in &mut others {
        other.send(long).await;
        assert_eq!(other.response().await, "+ Go on");
    }
    last.send(long).await;
    last.assert_waits().await;
    let (_, answer) = client.told().await;
    assert!(
        answer.starts_with(&format!("OK [MODIFIED {odd}] ")),
        "{answer:.60}"
    );
    assert_eq!(last.response().await, "+ Go on");
}

#[tokio::test]
async fn a_flag_set_through_one_mailbox_is_told_in_each() {
    let site = with(2).await;
    let archive = site.mail.mailbox(user(), "Archive").await;
    let id = inbox(&site).await.id;
    let copy = MailboxOp::copy_messages(id, archive, vec![2]);
    site.mail.act(user(), [copy]).await;
    let mut in_inbox = site.client().await;
    in_inbox.hear("SELECT INBOX (CONDSTORE)").await;
    let mut in_archive = site.client().await;
    in_archive.hear("SELECT Archive (CONDSTORE)").await;
    in_archive.hear("STORE 1 +FLAGS (\\Seen)").await;
    let now = modseq(&site).await;
    let changed = format!("* 2 FETCH (UID 2 FLAGS (\\Seen) MODSEQ ({now}))");
    assert_eq!(in_inbox.hear("NOOP").await, [changed]);
}

/// Whoever comes back with it would never hear of the removal.
#[tokio::test]
async fn no_modseq_is_given_above_a_removal_that_was_not_told() {
    let site = with(3).await;
    let known = modseq(&site).await;
    let mut client = with_qresync(&site).await;
    client.hear("SELECT INBOX").await;
    remove(&site, &[1]).await;
    let changed = flag(&site, &[3], "$seen").await;
    let line = format!("* 3 FETCH (UID 3 FLAGS (\\Seen) MODSEQ ({changed}))");
    let told = client.hear("FETCH 3 (UID)").await;
    // The removal is the next change after what was known.
    let held = up_to(known);
    assert_eq!(told, ["* 3 FETCH (UID 3)", &line, &held]);
    for command in [
        "STORE 2 +FLAGS (\\Flagged)",
        "STORE 2 +FLAGS.SILENT (\\Draft)",
        // It had it, and says so with its MODSEQ.
        "STORE 3 +FLAGS (\\Seen)",
        "FETCH 2 (MODSEQ)",
        "SEARCH MODSEQ 1",
        "SEARCH RETURN (MAX) MODSEQ 1",
        "SORT (DATE) UTF-8 MODSEQ 1",
    ] {
        let told = client.hear(command).await;
        assert_eq!(told.last(), Some(&held), "{command}");
    }
    // Neither here, where the removal is told with it.
    let told = client.hear("STATUS INBOX (HIGHESTMODSEQ)").await;
    let now = modseq(&site).await;
    let status = format!("* STATUS INBOX (HIGHESTMODSEQ {known})");
    assert_eq!(told, [&status, "* VANISHED 1", &up_to(now)]);
    let told = client.hear("STATUS INBOX (HIGHESTMODSEQ)").await;
    assert_eq!(told, [format!("* STATUS INBOX (HIGHESTMODSEQ {now})")]);
    let list = "LIST \"\" INBOX RETURN (STATUS (HIGHESTMODSEQ))";
    remove(&site, &[2]).await;
    let told = client.hear(list).await;
    assert_eq!(told[1], format!("* STATUS INBOX (HIGHESTMODSEQ {now})"));
}

/// Nor above an arrival it was not told of.
#[tokio::test]
async fn no_modseq_is_given_above_an_arrival_there_was_no_room_for() {
    let mail = MailStore::open(&[USER]).await;
    mail.append(user(), "INBOX", &[&[], &[]]).await;
    let stage = Arc::new(Stage::with_room(mail.kept(), 2));
    let site = Site { mail, stage };
    let known = modseq(&site).await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX (CONDSTORE)").await;
    site.mail.append(user(), "INBOX", &[&[]]).await;
    let changed = flag(&site, &[1], "$seen").await;
    for command in ["NOOP", "FETCH 1 (MODSEQ)"] {
        let told = client.hear(command).await;
        assert!(!told.iter().any(|line| line.contains("EXISTS")), "{told:?}");
        assert!(!told.contains(&up_to(changed)), "{told:?}");
    }
    let told = client.hear("FETCH 1 (MODSEQ)").await;
    let expected = [format!("* 1 FETCH (MODSEQ ({changed}))"), up_to(known)];
    assert_eq!(told, expected);
    assert!(site.events().contains(&Event::TooManySelected));
}

#[tokio::test]
async fn a_removal_the_client_makes_ends_with_the_modseq() {
    let site = with(4).await;
    let mut client = with_qresync(&site).await;
    client.hear("SELECT INBOX").await;
    client.hear("STORE 1:3 +FLAGS.SILENT (\\Deleted)").await;
    for (command, gone) in [("UID EXPUNGE 2", "2"), ("EXPUNGE", "1,3")] {
        let (told, answer) = client.say(command).await;
        assert_eq!(told, [format!("* VANISHED {gone}")]);
        let now = modseq(&site).await;
        assert_eq!(answer, format!("OK [HIGHESTMODSEQ {now}] Done"));
    }
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(client.ask("CLOSE").await, "OK Done");

    // Whoever did not enable it hears of the numbers.
    site.mail.append(user(), "INBOX", &[&[], &[]]).await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX (CONDSTORE)").await;
    client.hear("STORE 1:2 +FLAGS.SILENT (\\Deleted)").await;
    let (told, answer) = client.say("EXPUNGE").await;
    assert_eq!(told, ["* 2 EXPUNGE", "* 1 EXPUNGE"]);
    assert!(answer.starts_with("OK [HIGHESTMODSEQ "), "{answer}");
}

/// `APPEND` ends as any other command.
#[tokio::test]
async fn a_message_the_client_adds_comes_with_the_modseq() {
    let site = with(2).await;
    let mut client = with_qresync(&site).await;
    client.hear("SELECT INBOX").await;
    remove(&site, &[1]).await;
    let (told, answer) = client.append("APPEND INBOX", b"a: b\r\n\r\n").await;
    assert!(answer.starts_with("OK [APPENDUID "), "{answer}");
    let now = up_to(modseq(&site).await);
    assert_eq!(told, ["* VANISHED 1", "* 2 EXISTS", &now]);
}

#[tokio::test]
async fn a_client_that_comes_back_is_told_what_it_missed() {
    let site = with(8).await;
    let known = modseq(&site).await;
    remove(&site, &[2, 3]).await;
    let changed = flag(&site, &[5], "work").await;
    remove(&site, &[7]).await;
    site.mail.append(user(), "INBOX", &[&[], &[]]).await;
    let now = remove(&site, &[10]).await;
    let arrived = site
        .mail
        .store
        .memberships(user(), inbox(&site).await.id, 9..=9);
    let arrived = arrived.await.expect("read")[0].modseq;
    let told = told_since(&site, &known.to_string()).await;
    // New words are told before a message has them, and the MODSEQ last.
    assert!(told[1].starts_with("* FLAGS "), "{told:?}");
    let fetched = [
        format!("* 3 FETCH (UID 5 FLAGS (work) MODSEQ ({changed}))"),
        format!("* 6 FETCH (UID 9 FLAGS () MODSEQ ({arrived}))"),
        up_to(now),
    ];
    assert_eq!(told[0], "* VANISHED (EARLIER) 2:3,7,10");
    assert_eq!(told[told.len() - 3..], fetched);

    // Only of what it asks about.
    let told = told_since(&site, &format!("{known} 1:4,9")).await;
    assert_eq!(told[0], "* VANISHED (EARLIER) 2:3");
    assert_eq!(told[told.len() - 2..], fetched[1..]);
    assert!(!told.contains(&fetched[0]), "{told:?}");
    // It knows of what left up to the last message whose number is right.
    let told = told_since(&site, &format!("{known} (2,4 4,6)")).await;
    assert_eq!(told[0], "* VANISHED (EARLIER) 7,10");
    let told = told_since(&site, &format!("{known} (1,9 1,9)")).await;
    assert_eq!(told[0], "* VANISHED (EARLIER) 2:3,7,10");

    // Nothing changed after that, nor after what no server ever gave.
    for modseq in [now, now + 1, u64::MAX] {
        assert_eq!(told_since(&site, &modseq.to_string()).await, [up_to(now)]);
    }
    // Another UIDVALIDITY: nothing the client knows is of this Mailbox.
    let mut client = with_qresync(&site).await;
    let told = client.hear("SELECT INBOX (QRESYNC (99 1))").await;
    assert!(!told.iter().any(|line| line.contains("VANISHED")));
    assert_eq!(told.last(), Some(&up_to(now)));
}

/// The same two for a Mailbox that is open.
#[tokio::test]
async fn what_changed_since_is_fetched_with_what_left() {
    let site = with(6).await;
    let known = modseq(&site).await;
    let mut client = with_qresync(&site).await;
    client.hear("SELECT INBOX").await;
    remove(&site, &[2]).await;
    let first = flag(&site, &[5], "$seen").await;
    let second = flag(&site, &[4], "$seen").await;
    let now = remove(&site, &[3]).await;
    client.hear("NOOP").await;
    let command = format!("UID FETCH 1:* (UID) (CHANGEDSINCE {known} VANISHED)");
    let expected = [
        "* VANISHED (EARLIER) 2:3".to_owned(),
        format!("* 3 FETCH (UID 5 MODSEQ ({first}))"),
        format!("* 2 FETCH (UID 4 MODSEQ ({second}))"),
    ];
    assert_eq!(client.hear(&command).await, expected);
    let command = format!("UID FETCH 3:4 (UID) (CHANGEDSINCE {first} VANISHED)");
    let expected = [
        "* VANISHED (EARLIER) 3".to_owned(),
        format!("* 2 FETCH (UID 4 MODSEQ ({second}))"),
    ];
    assert_eq!(client.hear(&command).await, expected);
    let command = format!("FETCH 3 (UID) (CHANGEDSINCE {known})");
    let expected = [format!("* 3 FETCH (UID 5 MODSEQ ({first}))")];
    assert_eq!(client.hear(&command).await, expected);
    for since in [now, u64::MAX] {
        for vanished in ["", " VANISHED"] {
            let command = format!("UID FETCH 1:* FLAGS (CHANGEDSINCE {since}{vanished})");
            assert_eq!(client.hear(&command).await, NOTHING);
        }
    }

    // One that left and was not told yet is no message of the past.
    let gone = remove(&site, &[4]).await;
    let command = format!("UID FETCH 1:* (UID) (CHANGEDSINCE {now} VANISHED)");
    assert_eq!(client.hear(&command).await, ["* VANISHED 4", &up_to(gone)]);
}

/// `$` stands for messages in the commands with a condition too, `MODIFIED`
/// names them, and those that left are none of them.
#[tokio::test]
async fn a_saved_result_is_named_with_a_condition() {
    let site = with(6).await;
    let mut client = with_qresync(&site).await;
    client.hear("SELECT INBOX").await;
    client.hear("SEARCH RETURN (SAVE) 1,3:5").await;
    let known = modseq(&site).await;
    remove(&site, &[3]).await;
    let fifth = flag(&site, &[5, 6], "$seen").await;
    client.hear("NOOP").await;
    // The numbers are one less from there on.
    let command = format!("UID FETCH $ (UID) (CHANGEDSINCE {known} VANISHED)");
    let expected = [format!("* 4 FETCH (UID 5 MODSEQ ({fifth}))")];
    assert_eq!(client.hear(&command).await, expected);
    let command = format!("UID FETCH 2:3,$ (UID) (CHANGEDSINCE {known} VANISHED)");
    let vanished = "* VANISHED (EARLIER) 3".to_owned();
    let expected = [vanished, expected[0].clone()];
    assert_eq!(client.hear(&command).await, expected);
    for (prefix, modified) in [("", 4), ("UID ", 5)] {
        let command = format!("{prefix}STORE $ (UNCHANGEDSINCE {known}) +FLAGS.SILENT (x)");
        let (_, answer) = client.say(&command).await;
        let expected = format!("OK [MODIFIED {modified}] ");
        assert!(answer.starts_with(&expected), "{answer}");
        client.hear("STORE 1,3 -FLAGS.SILENT (x)").await;
        client.hear("NOOP").await;
        let flags = site.mail.flags(user(), inbox(&site).await.id).await;
        assert!(
            flags
                .iter()
                .all(|(_, flags)| !flags.contains(&"x".to_owned()))
        );
        // What was changed has a MODSEQ of now: only the fifth is refused.
        client.hear("SEARCH RETURN (SAVE) 4").await;
    }
}

/// The command is short whatever `$` stands for: the room of its answer is
/// taken for it.
#[tokio::test]
async fn the_rest_of_a_saved_result_is_named_with_the_room_it_takes() {
    let site = Site::open().await;
    let count = 2 * IMAP_SET_RANGES_MAX as u32 + 2;
    site.mail.fill(user(), "INBOX", u64::from(count)).await;
    let known = modseq(&site).await;
    let odd: Vec<u32> = (1..=count).step_by(2).collect();
    for uids in odd.chunks(MAIL_OP_MESSAGES_MAX) {
        flag(&site, uids, "x").await;
    }
    let mut client = site.reader(USER).await;
    client.hear("SEARCH RETURN (SAVE) KEYWORD x").await;
    let store = format!("UID STORE $ (UNCHANGEDSINCE {known}) +FLAGS.SILENT (\\Seen)");
    // It enables CONDSTORE, which is told once.
    let (_, answer) = client.say(&store).await;
    assert_eq!(answer, "NO [LIMIT] The command asks for too much at once");
    client.hear("SEARCH RETURN (SAVE) KEYWORD x NOT 1").await;

    let mut others = Vec::new();
    for _ in 1..IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX {
        let mut other = site.client().await;
        other.send("SELECT {9000}").await;
        assert_eq!(other.response().await, "+ Go on");
        others.push(other);
    }
    let answer = client.ask(&store).await;
    let expected = "NO [LIMIT] Too many long commands at once; try again later";
    assert_eq!(answer, expected);
    drop(others);
    let (_, answer) = client.say(&store).await;
    let odd: Vec<_> = odd[1..].iter().map(u32::to_string).collect();
    let expected = format!("OK [MODIFIED {}] ", odd.join(","));
    assert!(answer.starts_with(&expected), "{answer:.60}");
}

/// The last ones left while the client was away: `*` is none of those that are
/// there, with the records of them and without.
#[tokio::test]
async fn the_last_messages_that_left_are_told_whatever_the_star_stands_for() {
    let site = with(5).await;
    let known = modseq(&site).await;
    remove(&site, &[4, 5]).await;
    for (gone, range) in [(None, "4:5"), (Some([1, 2, 3]), "1:5")] {
        if let Some(gone) = gone {
            remove(&site, &gone).await;
        }
        let mut client = with_qresync(&site).await;
        client.hear("SELECT INBOX").await;
        for (set, expected) in [("1:*", range), ("5:*", "5"), ("*", "5")] {
            let command = format!("UID FETCH {set} (UID) (CHANGEDSINCE {known} VANISHED)");
            let told = client.hear(&command).await;
            let expected = format!("* VANISHED (EARLIER) {expected}");
            assert_eq!(told, [expected], "{set}");
        }
    }
    let pruned = site.mail.store.prune_changes(user(), LATER_UNIX_MS);
    pruned.await.expect("pruned");
    let mut client = with_qresync(&site).await;
    client.hear("SELECT INBOX").await;
    let command = format!("UID FETCH 1:* (UID) (CHANGEDSINCE {known} VANISHED)");
    let told = client.hear(&command).await;
    assert_eq!(told, ["* VANISHED (EARLIER) 1:5"]);
}

/// A session may be open for longer than the records are kept, and hear of
/// nothing meanwhile.
#[tokio::test]
async fn what_left_an_open_mailbox_is_told_without_a_record_of_it() {
    let site = Site::open().await;
    let count = 2 * MAIL_PAGE_MESSAGES_MAX as u32 + 100;
    site.mail.fill(user(), "INBOX", u64::from(count)).await;
    let mut by_uid = with_qresync(&site).await;
    by_uid.hear("SELECT INBOX").await;
    let mut by_number = site.reader(USER).await;
    let opened = modseq(&site).await;
    // The first and the last are among them, and the end of a page.
    let is_gone = |uid: &u32| uid % 3 == 1 || (490..=510).contains(uid) || *uid == count;
    let (gone, mut left): (Vec<u32>, Vec<u32>) = (1..=count).partition(is_gone);
    remove(&site, &gone).await;
    let pruned = site.mail.store.prune_changes(user(), LATER_UNIX_MS);
    pruned.await.expect("pruned");
    site.mail.append(user(), "INBOX", &[&[]]).await;
    left.push(count + 1);
    flag(&site, &[2], "$seen").await;

    // It hears of no removal here, and must not believe it did.
    let told = by_uid.hear("FETCH 2 (FLAGS)").await;
    let last = told.last().expect("told");
    assert!(!told.iter().any(|line| line.contains("VANISHED")));
    assert_eq!(*last, up_to(opened), "{told:?}");
    let told = by_uid.hear("NOOP").await;
    let (last, told) = told.split_last().expect("told");
    assert_eq!(*last, up_to(modseq(&site).await));
    let vanished = told.iter().filter(|line| line.contains("VANISHED"));
    let uids = vanished.flat_map(|line| ranges(line));
    let uids: Vec<u32> = uids.flat_map(|(first, last)| first..=last).collect();
    assert_eq!(uids, gone);

    let mut numbers: Vec<u32> = (1..=count).collect();
    for line in by_number.hear("NOOP").await {
        if let Some(number) = line[2..].strip_suffix(" EXPUNGE") {
            numbers.remove(number.parse::<usize>().expect("a number") - 1);
        } else if line.ends_with(" EXISTS") {
            numbers.push(count + 1);
            assert_eq!(line, format!("* {} EXISTS", numbers.len()));
        }
    }
    assert_eq!(numbers, left);
    for client in [&mut by_uid, &mut by_number] {
        assert_eq!(client.hear("NOOP").await, NOTHING);
    }
}

/// The marks a FETCH makes itself are no change to fetch again.
#[tokio::test]
async fn what_is_read_since_is_marked_and_given_once() {
    // More than are marked at once, by a slice of the store and more.
    let count = MAIL_OP_MESSAGES_MAX + 2 * MAIL_SLICE_ROWS_MAX;
    let site = with(count).await;
    let mut client = site.reader(USER).await;
    let told = client.hear("FETCH 1:* BODY[] (CHANGEDSINCE 1)").await;
    let bodies = told.iter().filter(|line| line.contains("BODY[]"));
    assert_eq!(bodies.count(), count);
    let seen = told.iter().filter(|line| line.contains("\\Seen"));
    assert_eq!(seen.count(), count);
}

/// What changes while the Mailbox is told is told once it is open, or its
/// MODSEQ would be above the one the client is given.
#[tokio::test]
async fn what_changes_while_a_client_comes_back_waits_for_the_end() {
    let site = Site::open().await;
    let count = 6_000;
    site.mail.fill(user(), "INBOX", u64::from(count)).await;
    let all: Vec<u32> = (1..=count).collect();
    for uids in all.chunks(MAIL_OP_MESSAGES_MAX) {
        flag(&site, uids, "$flagged").await;
    }
    let opened = modseq(&site).await;
    let mut client = with_qresync(&site).await;
    client.send("SELECT INBOX (QRESYNC (1 1))").await;
    // It is open, and there is no room for all of it on the way.
    client.response().await;
    let changed = flag(&site, &[count], "$seen").await;
    let (told, _) = client.told().await;
    assert_eq!(told.last(), Some(&up_to(opened)));
    assert!(told.iter().any(|line| line.starts_with("* 1 FETCH ")));
    let of_last = format!("* {count} FETCH ");
    assert!(!told.iter().any(|line| line.starts_with(&of_last)));
    let line = format!("{of_last}(UID {count} FLAGS (\\Flagged \\Seen) MODSEQ ({changed}))");
    assert_eq!(client.hear("NOOP").await, [line]);
}

/// The records are gone, or never came: what is not there says enough, and
/// nothing more is asked for.
#[tokio::test]
async fn below_the_floor_every_uid_that_is_not_there_is_told() {
    let site = with(9).await;
    let known = modseq(&site).await;
    remove(&site, &[2, 3]).await;
    let changed = flag(&site, &[5], "$seen").await;
    let now = remove(&site, &[9]).await;
    let line = format!("* 3 FETCH (UID 5 FLAGS (\\Seen) MODSEQ ({changed}))");
    let whole = ["* VANISHED (EARLIER) 2:3,9".to_owned(), line, up_to(now)];
    assert_eq!(told_since(&site, &known.to_string()).await, whole);
    let pruned = site.mail.store.prune_changes(user(), LATER_UNIX_MS);
    pruned.await.expect("pruned");
    assert_eq!(told_since(&site, &known.to_string()).await, whole);
    // From below as from the floor itself.
    assert_eq!(told_since(&site, "1").await[0], whole[0]);
    assert_eq!(told_since(&site, &now.to_string()).await, [up_to(now)]);
    let told = told_since(&site, &format!("{known} 3:4294967295")).await;
    assert_eq!(told[0], "* VANISHED (EARLIER) 3,9");
    let told = told_since(&site, &format!("{known} (5 7)")).await;
    assert_eq!(told[0], "* VANISHED (EARLIER) 9");

    // An import knows nothing of what left before it.
    let id = inbox(&site).await.id.allocated();
    let sql = format!(
        "UPDATE mailbox_floors SET vanished_floor = 0, import_modseq = {now}
         WHERE mailbox_id = {id}"
    );
    let database = DatabaseName::Account(user());
    let written = site.mail.store.tamper(database, sql).await;
    written.expect("written");
    let known = (now - 1).to_string();
    let expected = ["* VANISHED (EARLIER) 2:3,9".to_owned(), up_to(now)];
    assert_eq!(told_since(&site, &known).await, expected);
}

/// Every second message left, with the records of it and without: a client
/// that says it knows everything there can be costs what there is.
#[tokio::test]
async fn the_answers_about_a_large_mailbox_are_cut_and_none_is_too_long() {
    let site = Site::open().await;
    let count = 5_000;
    site.mail.fill(user(), "INBOX", u64::from(count)).await;
    let gone: Vec<u32> = (2..=count).step_by(2).collect();
    for uids in gone.chunks(1_000) {
        remove(&site, uids).await;
    }
    let now = modseq(&site).await;
    let too_many: Vec<_> = (0..=IMAP_SET_RANGES_MAX as u32)
        .map(|at| (2 * at + 1).to_string())
        .collect();
    let too_many = format!("1 {}", too_many.join(","));
    for is_pruned in [false, true] {
        for known in ["1", "1 1:4294967295", &too_many] {
            let told = told_since(&site, known).await;
            let (last, told) = told.split_last().expect("told");
            assert_eq!(*last, up_to(now));
            let mut uids = Vec::new();
            for line in told {
                assert!(line.starts_with("* VANISHED (EARLIER) "), "{line}");
                assert!(line.len() < SESSION_WRITE_BUFFER_BYTES as usize);
                let ranges = ranges(line);
                assert!(ranges.len() <= IMAP_ANSWER_RANGES_MAX);
                uids.extend(ranges.iter().flat_map(|(first, last)| *first..=*last));
            }
            uids.sort_unstable();
            assert_eq!(uids, gone, "pruned: {is_pruned}, {}", known.len());
        }
        let pruned = site.mail.store.prune_changes(user(), LATER_UNIX_MS);
        pruned.await.expect("pruned");
    }
}

/// More than are held at once, for either kind of client.
#[tokio::test]
async fn many_removals_are_told_whole_to_an_open_mailbox() {
    let site = Site::open().await;
    let count = 2 * IMAP_REMOVALS_HELD_MAX as u32 + 700;
    site.mail.fill(user(), "INBOX", u64::from(count)).await;
    let mut by_uid = with_qresync(&site).await;
    by_uid.hear("SELECT INBOX").await;
    let mut by_number = site.reader(USER).await;
    let left: Vec<u32> = (1..=count).filter(|uid| uid % 3 == 0).collect();
    let gone: Vec<u32> = (1..=count).filter(|uid| uid % 3 != 0).collect();
    // Not in the order of the UIDs.
    for uids in gone.chunks(1_000).rev() {
        remove(&site, uids).await;
    }
    let told = by_uid.hear("NOOP").await;
    let (last, told) = told.split_last().expect("told");
    assert_eq!(*last, up_to(modseq(&site).await));
    let is_short = |line: &String| ranges(line).len() <= IMAP_ANSWER_RANGES_MAX;
    assert!(told.iter().all(is_short), "a line is too long");
    let mut uids: Vec<u32> = told
        .iter()
        .flat_map(|line| ranges(line))
        .flat_map(|(first, last)| first..=last)
        .collect();
    uids.sort_unstable();
    assert_eq!(uids, gone);
    let mut numbers: Vec<u32> = (1..=count).collect();
    for line in by_number.hear("NOOP").await {
        let number = line[2..].strip_suffix(" EXPUNGE").expect("a removal");
        numbers.remove(number.parse::<usize>().expect("a number") - 1);
    }
    assert_eq!(numbers, left);
}

/// All the sessions of an account come back to a large Mailbox and read
/// nothing: they hold nothing another one waits for, of their account either.
#[tokio::test]
async fn whoever_reads_nothing_of_what_it_missed_holds_nobody_up() {
    let site = Site::of(&[USER, USER + 1]).await;
    let count = 6_000;
    site.mail.fill(user(), "INBOX", u64::from(count)).await;
    let gone: Vec<u32> = (2..=count).step_by(2).collect();
    for uids in gone.chunks(1_000) {
        remove(&site, uids).await;
    }
    let kept: Vec<u32> = (1..=count).step_by(2).collect();
    for uids in kept.chunks(1_000) {
        flag(&site, uids, "$seen").await;
    }
    let mut silent = Vec::new();
    for at in 1..IMAP_SESSIONS_PER_ACCOUNT_MAX {
        let mut client = with_qresync(&site).await;
        if at % 2 == 0 {
            client.hear("SELECT INBOX").await;
            let command = "UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1 VANISHED)";
            client.send(command).await;
        } else {
            client.send("SELECT INBOX (QRESYNC (1 1))").await;
        }
        client.send("STORE 1:* +FLAGS (\\Flagged)").await;
        client.stream.flush().await.expect("sent");
        silent.push(client);
    }
    let (other, own) = (USER + 1, USER);
    site.mail.append(account(other), "INBOX", &[&[]]).await;
    for user in [other, own] {
        let served = async {
            let mut client = Client::connect(&site.stage, user).await;
            client.hear("ENABLE QRESYNC").await;
            client.hear("SELECT INBOX (QRESYNC (1 1))").await;
            client
                .hear("UID FETCH 1 (FLAGS) (CHANGEDSINCE 1 VANISHED)")
                .await;
            client
                .hear("STORE 1 (UNCHANGEDSINCE 1) +FLAGS (\\Seen)")
                .await;
        };
        let served = tokio::time::timeout(Duration::from_secs(60), served).await;
        served.expect("nobody holds it up");
    }
}
