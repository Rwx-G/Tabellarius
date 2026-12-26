//! The orders clients ask for, and what they are told of them.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::time::Duration;

use client::{Client, Site, TOO_LONG, USER, user};
use mail_store::account;
use tabellarius_imap::Event;
use tabellarius_search::SearchMemory;
use tabellarius_store::DatabaseName;
use tabellarius_types::limits::{
    IMAP_APPENDS_PER_ACCOUNT_MAX, IMAP_COMMAND_MAX_BYTES, IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX,
    IMAP_ORDERS_PLACES_MAX, IMAP_SEARCH_MAX_BYTES, IMAP_SEARCH_RANGE_BYTES,
    IMAP_SESSIONS_PER_ACCOUNT_MAX, SESSION_WRITE_BUFFER_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::timeout;

const OTHER: u64 = 8;
/// How long who waits for nobody may take, on a machine that does the rest of
/// the tests too.
const SOON: Duration = Duration::from_secs(20);
const TOO_MUCH: &str = "NO [LIMIT] The search asks for too much at once";

impl Client {
    /// What the one answer to `command` tells, which comes without a wait for
    /// anybody.
    async fn hear_soon(&mut self, command: &str) -> String {
        let told = timeout(SOON, self.hear(command)).await;
        let told = told.unwrap_or_else(|_| panic!("it waits: {:.60}", command));
        told.into_iter().next().expect("an answer")
    }
}

/// A mail called `name`, that answers another one unless this has no name.
fn mail(name: &str, answered: &str, [from, date, subject]: [&str; 3]) -> String {
    let answers = match answered {
        "" => String::new(),
        _ => format!("In-Reply-To: <{answered}@example.org>\n"),
    };
    format!(
        "From: {from}@example.org\nTo: {name}-to@example.org\nCc: {from}-cc@example.org\n\
         Date: {date} Dec 2026 10:00:00 +0000\nSubject: {subject}\n\
         Message-ID: <{name}@example.org>\n{answers}\nword\n"
    )
}

/// Adds a message received on this day the way clients do: it is put in its
/// Conversation.
async fn add(client: &mut Client, day: usize, mail: &str) {
    let mail = mail.replace('\n', "\r\n");
    let command = format!("APPEND INBOX \"{day:02}-Dec-2026 10:00:00 +0000\"");
    let (_, answer) = client.append(&command, mail.as_bytes()).await;
    assert!(answer.starts_with("OK "), "{answer}");
}

/// A site whose INBOX has a message for each of `mails`, the last one received
/// before the others, and a client that selected it.
async fn with(mails: &[String]) -> (Site, Client) {
    let site = Site::open().await;
    let mut client = site.client().await;
    for (at, mail) in mails.iter().enumerate() {
        add(&mut client, 20 - at, mail).await;
    }
    client.hear("SELECT INBOX").await;
    (site, client)
}

/// Three messages, the second one below the first, whose UIDs are 2 to 4.
async fn with_three() -> (Site, Client) {
    let (site, mut client) = with(&[
        mail("gone", "", ["x", "1", "Gone"]),
        mail("a", "", ["carol", "3", "Zebra"]),
        mail("b", "a", ["alice", "4", "Re: Zebra"]),
        mail("c", "", ["bob", "2", "Yellow"]),
    ])
    .await;
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    (site, client)
}

#[tokio::test]
async fn messages_are_told_in_the_order_asked_for() {
    let (_site, mut client) = with_three().await;
    for (command, expected) in [
        ("SORT (ARRIVAL) UTF-8 ALL", "* SORT 3 2 1"),
        ("SORT (REVERSE ARRIVAL) UTF-8 ALL", "* SORT 1 2 3"),
        ("SORT (DATE) UTF-8 ALL", "* SORT 3 1 2"),
        ("SORT (FROM) US-ASCII ALL", "* SORT 2 3 1"),
        ("sort (cc) utf-8 all", "* SORT 2 3 1"),
        ("SORT (REVERSE TO) UTF-8 ALL", "* SORT 3 2 1"),
        ("SORT (SUBJECT REVERSE DATE) UTF-8 ALL", "* SORT 3 2 1"),
        ("SORT (SUBJECT DATE SUBJECT) UTF-8 ALL", "* SORT 3 1 2"),
        ("SORT (SIZE) UTF-8 2", "* SORT 2"),
        ("UID SORT (DATE) UTF-8 ALL", "* SORT 4 2 3"),
        ("UID SORT (DATE) UTF-8 UID 1:2,4", "* SORT 4 2"),
        ("UID SORT (DATE) UTF-8 1:2 SUBJECT zebra", "* SORT 2 3"),
        ("SORT (DATE) UTF-8 SEEN", "* SORT"),
        ("THREAD REFERENCES UTF-8 ALL", "* THREAD (3)(1 2)"),
        ("UID THREAD REFERENCES UTF-8 ALL", "* THREAD (4)(2 3)"),
        ("uid thread references us-ascii 2:3", "* THREAD (4)(3)"),
        ("THREAD REFERENCES UTF-8 SEEN", "* THREAD"),
    ] {
        assert_eq!(client.hear(command).await, [expected], "{command}");
    }
}

/// RFC 7162, section 3.1.9.
#[tokio::test]
async fn the_modseq_goes_with_an_order_and_not_with_conversations() {
    let (site, mut client) = with_three().await;
    client.hear("ENABLE CONDSTORE").await;
    client.hear("SELECT INBOX").await;
    let modseq_of = async |client: &mut Client, number: u32| {
        let told = client.hear(&format!("FETCH {number} (MODSEQ)")).await;
        let digits = told[0].rsplit(['(', ')']).nth(2).expect("a MODSEQ");
        digits.parse::<u64>().expect("a number")
    };
    client.hear("STORE 3 +FLAGS.SILENT (x)").await;
    client.hear("STORE 1 +FLAGS.SILENT (x)").await;
    let [first, second, third] = [
        modseq_of(&mut client, 1).await,
        modseq_of(&mut client, 2).await,
        modseq_of(&mut client, 3).await,
    ];
    assert!(second < third && third < first);
    for (command, expected) in [
        (
            "SORT (DATE) UTF-8 MODSEQ 1".to_owned(),
            format!("* SORT 3 1 2 (MODSEQ {first})"),
        ),
        (
            "UID SORT (DATE) UTF-8 2:3 MODSEQ 1".to_owned(),
            format!("* SORT 4 3 (MODSEQ {third})"),
        ),
        (
            format!("SORT (DATE) UTF-8 NOT MODSEQ {third}"),
            format!("* SORT 2 (MODSEQ {second})"),
        ),
        (
            format!("SORT (DATE) UTF-8 MODSEQ {}", first + 1),
            "* SORT".to_owned(),
        ),
        (
            "SORT (DATE) UTF-8 ALL".to_owned(),
            "* SORT 3 1 2".to_owned(),
        ),
        (
            "THREAD REFERENCES UTF-8 MODSEQ 1".to_owned(),
            "* THREAD (3)(1 2)".to_owned(),
        ),
        (
            format!("UID THREAD REFERENCES UTF-8 MODSEQ {third}"),
            "* THREAD (4)(2)".to_owned(),
        ),
    ] {
        assert_eq!(client.hear(&command).await, [expected], "{command}");
    }
    // One that changed, and of which the client was not told yet.
    let mut other = site.reader(USER).await;
    other.hear("STORE 2 +FLAGS.SILENT (y)").await;
    let now = modseq_of(&mut other, 2).await;
    let told = client.hear("SORT (DATE) UTF-8 MODSEQ 1").await;
    assert_eq!(told[0], format!("* SORT 3 1 2 (MODSEQ {now})"));
}

/// RFC 9051 has another answer to `SEARCH`, and nothing of `SORT` and `THREAD`:
/// both stay as RFC 5256 has them, and so does their charset, which has to be
/// named.
#[tokio::test]
async fn the_answers_are_the_same_for_a_client_of_the_other_revision() {
    let (_site, mut client) = with_three().await;
    for enabled in ["IMAP4rev2", "UTF8=ACCEPT"] {
        client.hear(&format!("ENABLE {enabled}")).await;
        client.hear("SELECT INBOX").await;
        for (command, expected) in [
            ("SEARCH ALL", "* ESEARCH (TAG \"t\") ALL 1:3"),
            ("SORT (DATE) UTF-8 ALL", "* SORT 3 1 2"),
            ("UID SORT (FROM) US-ASCII SUBJECT zebra", "* SORT 3 2"),
            ("SORT (DATE) UTF-8 SEEN", "* SORT"),
            ("THREAD REFERENCES UTF-8 ALL", "* THREAD (3)(1 2)"),
        ] {
            assert_eq!(client.hear(command).await, [expected], "{command}");
        }
        for command in ["SORT (DATE) ALL", "THREAD REFERENCES ALL"] {
            let answer = client.ask(command).await;
            assert!(answer.starts_with("BAD "), "{command}: {answer}");
        }
    }
}

/// Orders have the numbers the client has after it was told of a removal while
/// it waited, and once it came back.
#[tokio::test]
async fn an_order_follows_what_was_told_in_idle_and_at_the_return() {
    let (site, mut client) = with_three().await;
    let mut other = site.reader(USER).await;
    client.hear("ENABLE QRESYNC").await;
    let told = client.hear("SELECT INBOX").await;
    let value = |name: &str| {
        let mut values = told.iter().filter_map(|line| line.split_once(name));
        let (_, rest) = values.next().expect("told");
        rest.split_once(']').expect("a code").0.to_owned()
    };
    let known = format!("{} {}", value("[UIDVALIDITY "), value("[HIGHESTMODSEQ "));
    client.send("IDLE").await;
    assert_eq!(client.response().await, "+ Idling");
    // The first message of the Conversation, whose answer stays.
    other.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    while client.response().await != "* VANISHED 2" {}
    client.stream.write_all(b"DONE\r\n").await.expect("sent");
    client.told().await;
    let orders = [
        ("SORT (DATE) UTF-8 ALL", "* SORT 2 1"),
        ("UID SORT (DATE) UTF-8 ALL", "* SORT 4 3"),
        ("THREAD REFERENCES UTF-8 ALL", "* THREAD (2)(1)"),
        ("UID THREAD REFERENCES UTF-8 1:2", "* THREAD (4)(3)"),
    ];
    for (command, expected) in orders {
        assert_eq!(client.hear(command).await, [expected], "{command}");
    }
    client.leave().await;

    // Another one that goes and one that comes, while the client is away.
    add(&mut other, 21, &mail("d", "b", ["dave", "5", "Re: Zebra"])).await;
    other.hear("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    let mut client = site.client().await;
    client.hear("ENABLE QRESYNC").await;
    let told = client
        .hear(&format!("SELECT INBOX (QRESYNC ({known}))"))
        .await;
    assert!(
        told.contains(&"* VANISHED (EARLIER) 2,4".to_owned()),
        "{told:?}"
    );
    for (command, expected) in [
        ("SORT (REVERSE DATE) UTF-8 ALL", "* SORT 2 1"),
        ("UID SORT (REVERSE DATE) UTF-8 ALL", "* SORT 5 3"),
        ("THREAD REFERENCES UTF-8 ALL", "* THREAD (1 2)"),
        ("UID THREAD REFERENCES UTF-8 ALL", "* THREAD (3 5)"),
    ] {
        assert_eq!(client.hear(command).await, [expected], "{command}");
    }
}

/// Of the Conversation RFC 5256 shows, with another beginning.
#[tokio::test]
async fn a_conversation_is_told_as_the_standard_does() {
    let mut mails = Vec::new();
    for (name, answered) in [
        ("0", ""),
        ("1", "0"),
        ("2", "0"),
        ("3", "2"),
        ("6", "3"),
        ("4", "6"),
        ("23", "4"),
        ("44", "6"),
    ] {
        let day = (mails.len() + 1).to_string();
        mails.push(mail(name, answered, ["a", &day, "Lunch"]));
    }
    let (_site, mut client) = with(&mails).await;
    let told = client.hear("THREAD REFERENCES UTF-8 ALL").await;
    assert_eq!(told, ["* THREAD (1 (2)(3 4 5 (6 7)(8)))"]);
    // Those below a message that was not found take its place.
    let told = client.hear("THREAD REFERENCES UTF-8 2:*").await;
    assert_eq!(told, ["* THREAD ((2)(3 4 5 (6 7)(8)))"]);
    let told = client.hear("THREAD REFERENCES UTF-8 2:4,7:*").await;
    assert_eq!(told, ["* THREAD ((2)(3 4 (7)(8)))"]);
}

#[tokio::test]
async fn an_order_that_cannot_be_given_says_why() {
    let (site, mut client) = with(&[mail("a", "", ["a", "1", "Lunch"])]).await;
    site.events();
    let of_64 = ["ALL"; 64].join(" ");
    let of_65 = ["SEEN"; 65].join(" ");
    for (order, one) in [
        ("SORT (DATE)", "* SORT 1"),
        ("THREAD REFERENCES", "* THREAD (1)"),
    ] {
        // As many conditions as a SEARCH may have.
        assert_eq!(client.hear(&format!("{order} UTF-8 {of_64}")).await, [one]);
        for (search, expected) in [
            (
                "KOI8-R TEXT x",
                "NO [BADCHARSET (US-ASCII UTF-8)] The texts have to be in UTF-8",
            ),
            (
                "UTF-8 TEXT \"...\"",
                "NO [CANNOT] A text to search needs a letter or a digit",
            ),
            (&format!("UTF-8 {of_65}"), TOO_MUCH),
            ("ALL", "BAD Invalid arguments"),
            ("UTF-8 RETURN (COUNT) ALL", "BAD Invalid arguments"),
        ] {
            let command = format!("{order} {search}");
            assert_eq!(client.ask(&command).await, expected, "{command}");
        }
        assert_eq!(site.events(), [Event::SearchTooCostly]);
    }
    for malformed in [
        "SORT (DISPLAYFROM) UTF-8 ALL",
        "SORT () UTF-8 ALL",
        "THREAD ORDEREDSUBJECT UTF-8 ALL",
    ] {
        assert_eq!(client.ask(malformed).await, "BAD Invalid arguments");
    }
    client.hear("CLOSE").await;
    for command in ["SORT (DATE) UTF-8 ALL", "UID THREAD REFERENCES UTF-8 ALL"] {
        assert_eq!(client.ask(command).await, "BAD No Mailbox is selected");
    }
}

/// The charset is an argument both have to be given, whatever is enabled.
#[tokio::test]
async fn the_charset_is_named_where_all_is_utf8_too() {
    let (_site, mut client) = with(&[mail("a", "", ["a", "1", "=?utf-8?q?=C3=A9t=C3=A9?="])]).await;
    client.hear("ENABLE UTF8=ACCEPT").await;
    let told = client
        .hear("SORT (DATE) UTF-8 SUBJECT \"\u{e9}t\u{e9}\"")
        .await;
    assert_eq!(told, ["* SORT 1"]);
    let told = client.hear("THREAD REFERENCES UTF-8 SUBJECT ete").await;
    assert_eq!(told, ["* THREAD (1)"]);
}

#[tokio::test]
async fn a_saved_result_is_put_in_order_and_stays() {
    let (_site, mut client) = with_three().await;
    client.hear("SEARCH RETURN (SAVE) 1,3").await;
    for _ in 0..2 {
        assert_eq!(client.hear("SORT (DATE) UTF-8 $").await, ["* SORT 3 1"]);
        let told = client.hear("UID THREAD REFERENCES UTF-8 $").await;
        assert_eq!(told, ["* THREAD (4)(2)"]);
        // What another one finds is not what is saved.
        client.hear("SORT (DATE) UTF-8 2").await;
        client.hear("THREAD REFERENCES UTF-8 2").await;
    }
}

/// Its numbers are those it knows: what came is told of later, and what went is
/// said to have gone.
#[tokio::test]
async fn a_client_is_told_of_the_messages_it_knows() {
    let (site, mut client) = with_three().await;
    let mut other = site.reader(USER).await;
    let answer = mail("d", "b", ["d", "5", "Re: Zebra"]);
    add(&mut other, 1, &answer).await;
    for (command, expected) in [
        ("THREAD REFERENCES UTF-8 ALL", "* THREAD (3)(1 2)"),
        ("THREAD REFERENCES UTF-8 ALL", "* THREAD (3)(1 2 4)"),
    ] {
        let told = client.hear(command).await;
        assert_eq!(told[0], expected);
        assert_eq!(told.contains(&"* 4 EXISTS".to_owned()), told.len() > 1);
    }
    let answer = mail("e", "c", ["e", "6", "Re: Yellow"]);
    add(&mut other, 1, &answer).await;
    let told = client.hear("UID SORT (REVERSE DATE) UTF-8 ALL").await;
    assert_eq!(told[..2], ["* SORT 5 3 2 4", "* 5 EXISTS"]);

    other.hear("UID STORE 3 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    let some_went = "OK [EXPUNGEISSUED] Done, without the messages that have been deleted";
    for (command, expected) in [
        ("SORT (DATE) UTF-8 ALL", "* SORT 3 1 4 5"),
        ("THREAD REFERENCES UTF-8 ALL", "* THREAD (3 5)(1 4)"),
    ] {
        let (told, answer) = client.say(command).await;
        assert_eq!(told[0], expected);
        assert_eq!(answer, some_went);
        assert!(!told.iter().any(|told| told.ends_with("EXPUNGE")));
    }
    let (told, answer) = client.say("UID THREAD REFERENCES UTF-8 ALL").await;
    assert_eq!(told, ["* THREAD (4 6)(2 5)", "* 2 EXPUNGE"]);
    assert_eq!(answer, "OK Done");
}

/// One message that ends more lists than a write has room for.
#[tokio::test]
async fn as_many_lists_end_as_have_begun() {
    const LEVELS: usize = 12_000;
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 2 * LEVELS as u64).await;
    // Each message of an odd number is answered by the next two.
    // The identifier it answers is the sixth field of its details, after
    // their version.
    let sql = "CREATE TEMP TABLE named AS
                   SELECT id, 'm' || id AS name, 'm' || (id - 1 - id % 2) AS answered FROM messages;
               UPDATE messages SET thread_id = 1, header_message_id = name,
                   details = unhex('000000000000' || '01' || printf('%02x', length(answered))
                       || hex(answered) || '00000000000000')
                   FROM named WHERE named.id = messages.id;
               DROP TABLE named;";
    let database = DatabaseName::Account(user());
    site.mail
        .store
        .tamper(database, sql)
        .await
        .expect("changed");
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    let told = client.hear("THREAD REFERENCES UTF-8 ALL").await;
    let deepest = told[0].rsplit(|c: char| c != ')').next().expect("an end");
    assert_eq!(deepest.len(), LEVELS);
}

/// More messages than an account has room for are refused; what a Mailbox of
/// the reference size has is told.
#[tokio::test]
async fn an_order_of_too_many_messages_is_refused() {
    let site = Site::open().await;
    // Three bytes each: the number, and the parentheses in the same bytes.
    let most = IMAP_SEARCH_MAX_BYTES as u64 / 3;
    site.mail.fill(user(), "Archive", most + 1).await;
    let mut client = site.client_in(USER, "Archive").await;
    site.events();
    let too_many = "NO [LIMIT] Too many messages to put in order; search for fewer";
    for order in ["SORT (REVERSE ARRIVAL)", "THREAD REFERENCES"] {
        let of_all = format!("{order} UTF-8 ALL");
        client.send(&of_all).await;
        let (told, answer) = client.told_in_time(&of_all).await;
        assert_eq!((told, answer.as_str()), (vec![], too_many));
        // One more for each that took too long.
        assert_eq!(site.events().last(), Some(&Event::SearchTooCostly));
        let told = client.hear(&format!("{order} UTF-8 1:{most}")).await;
        assert_eq!(numbers_in(&told[0]), most);
    }
}

fn numbers_in(told: &str) -> u64 {
    let numbers = told.split(|c: char| !c.is_ascii_digit());
    numbers.filter(|number| !number.is_empty()).count() as u64
}

/// As many ranges, by numbers one byte long at least, that touch no other.
fn ranges(count: usize) -> String {
    let odd = (0..count).map(|at| (2 * at + 1).to_string());
    odd.collect::<Vec<_>>().join(",")
}

/// A search that is as short as can be, and has to have `places` of the account.
fn search_with(places: usize) -> String {
    let ranges_of_a_place = IMAP_COMMAND_MAX_BYTES / IMAP_SEARCH_RANGE_BYTES;
    let count = match places {
        1 => SESSION_WRITE_BUFFER_BYTES as usize / IMAP_SEARCH_RANGE_BYTES + 1,
        _ => ranges_of_a_place * (places - 1) + 1,
    };
    format!("SEARCH RETURN (COUNT) {}", ranges(count))
}

/// Whoever does not read what it is told holds the places that takes, no more
/// and no fewer: the few messages found among many need none.
#[tokio::test]
async fn those_who_do_not_read_hold_the_places_of_what_they_are_told() {
    const PLACE: usize = IMAP_COMMAND_MAX_BYTES;
    let site = Site::of(&[USER, OTHER]).await;
    for user in [USER, OTHER] {
        // More than 16 bits number: three bytes for each message.
        site.mail.fill(account(user), "Archive", 90_000).await;
    }
    let few = SESSION_WRITE_BUFFER_BYTES as usize;
    let mut other = site.client_in(OTHER, "Archive").await;
    let mut asking = site.client_in(USER, "Archive").await;
    for order in ["SORT (SIZE)", "UID THREAD REFERENCES"] {
        for (bytes, held) in [
            (few, 0),
            (few + 3, 1),
            (PLACE, 1),
            (PLACE + 3, 2),
            (2 * PLACE, 2),
            (2 * PLACE + 3, 3),
            (3 * PLACE + 3, 4),
            (4 * PLACE, 4),
        ] {
            let mut stalled = site.client_in(USER, "Archive").await;
            let found = bytes / 3;
            stalled.stall(&format!("{order} UTF-8 1:{found}")).await;
            let free = IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX - held;
            let what = format!("{order} of {found}");
            if free > 0 {
                let answered = asking.hear_soon(&search_with(free)).await;
                assert!(answered.starts_with("* ESEARCH "), "{what}: {answered}");
            }
            let whole = search_with(IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX);
            other.hear_soon(&whole).await;
            let too_many = search_with(free + 1);
            if held > 0 {
                asking.send(&too_many).await;
                asking.assert_waits().await;
            }
            let (told, answer) = stalled.told().await;
            assert_eq!(answer, "OK Done");
            assert_eq!(numbers_in(&told[0]), found as u64, "{what}");
            if held > 0 {
                let told = timeout(SOON, asking.told_in_time(&too_many)).await;
                assert_eq!(told.expect("they are free").1, "OK Done");
            }
            stalled.leave().await;
        }
    }
}

/// Sets that take every place of the account while they are searched, and an
/// answer that takes none.
#[tokio::test]
async fn what_was_asked_for_gives_its_places_back() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 50_000).await;
    let whole = IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX;
    let saved = search_with(whole).replace("COUNT", "SAVE");
    let mut other = site.client_in(USER, "Archive").await;
    for order in ["SORT (SIZE)", "THREAD REFERENCES"] {
        let mut stalled = site.client_in(USER, "Archive").await;
        stalled.hear(&saved).await;
        stalled.stall(&format!("{order} UTF-8 $ 1:4000")).await;
        other.hear_soon(&search_with(whole)).await;
        assert_eq!(numbers_in(&stalled.told().await.0[0]), 2_000);
        stalled.leave().await;
    }
}

/// The sets of a search need places where what it finds needs none.
#[tokio::test]
async fn what_is_asked_for_has_its_places_too() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 50_000).await;
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let mut client = site.client_in(USER, "Archive").await;
        client.stall("SORT (SIZE) UTF-8 ALL").await;
        stalled.push(client);
    }
    let sets = ranges(SESSION_WRITE_BUFFER_BYTES as usize / IMAP_SEARCH_RANGE_BYTES + 1);
    let mut client = site.client_in(USER, "Archive").await;
    for command in [
        format!("SEARCH RETURN (COUNT) {sets}"),
        format!("SORT (SIZE) UTF-8 {sets}"),
        format!("THREAD REFERENCES UTF-8 {sets}"),
    ] {
        client.send(&command).await;
        client.assert_waits().await;
        let mut read = stalled.pop().expect("one that holds two");
        assert_eq!(read.told().await.1, "OK Done");
        let told = timeout(SOON, client.told_in_time(&command)).await;
        let told = told.expect("room for it");
        assert_eq!(told.1, "OK Done");
        read.stall("SORT (SIZE) UTF-8 ALL").await;
        stalled.push(read);
    }
}

/// An upload that goes on, which has a place, holds up no order that finds few
/// messages, and not that of the largest Mailbox either.
#[tokio::test]
async fn an_upload_leaves_room_for_the_orders() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 50_000).await;
    let mut client = site.client_in(USER, "Archive").await;
    let mut uploads = Vec::new();
    for _ in 0..IMAP_APPENDS_PER_ACCOUNT_MAX {
        let mut upload = site.client().await;
        upload.send("APPEND INBOX {20000000}").await;
        assert_eq!(upload.response().await, "+ Go on");
        let part = vec![b'x'; 3_000_000];
        upload.stream.write_all(&part).await.expect("sent");
        uploads.push(upload);
        for order in ["SORT (DATE)", "THREAD REFERENCES"] {
            let command = format!("{order} UTF-8 SUBJECT nothing");
            let told = client.hear_soon(&command).await;
            assert_eq!(numbers_in(&told), 0);
        }
        let told = client.hear_soon("SORT (DATE) UTF-8 ALL").await;
        assert_eq!(numbers_in(&told), 50_000);
        if uploads.len() == 1 {
            let told = client.hear_soon("THREAD REFERENCES UTF-8 ALL").await;
            assert_eq!(numbers_in(&told), 50_000);
        }
    }
    // The Conversations of all of them have parentheses, for which two places
    // are not enough. While they wait the memory of the search is there for all,
    // and for what the account asks that takes no place.
    let whole = "THREAD REFERENCES UTF-8 ALL";
    client.send(whole).await;
    client.assert_waits().await;
    let all = SearchMemory::take(&*site.stage.delivery, u64::MAX);
    let all = timeout(SOON, all).await;
    drop(all.expect("the search gave its memory back"));
    let mut other = site.client_in(USER, "Archive").await;
    let told = other.hear_soon("THREAD REFERENCES UTF-8 1:2000").await;
    assert_eq!(numbers_in(&told), 2_000);
    drop(uploads.pop());
    let told = timeout(SOON, client.told_in_time(whole)).await;
    let (told, answer) = told.expect("there is room");
    assert_eq!((numbers_in(&told[0]), answer.as_str()), (50_000, "OK Done"));
}

/// Every client of an account that asks for a long order at once has it, in turn:
/// none is refused for the time the others take. The one that has the turn is
/// kept waiting here until its own time is over.
#[tokio::test]
async fn all_the_clients_of_an_account_may_ask_for_an_order_at_once() {
    // Enough for an answer that needs a place.
    const MESSAGES: u64 = 5_000;
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", MESSAGES).await;
    let mut clients = Vec::new();
    for _ in 0..IMAP_SESSIONS_PER_ACCOUNT_MAX {
        clients.push(site.client_in(USER, "Archive").await);
    }
    let memory = SearchMemory::take(&*site.stage.delivery, u64::MAX).await;
    let mut asking = JoinSet::new();
    for mut client in clients {
        client.send("THREAD REFERENCES UTF-8 ALL").await;
        asking.spawn(async move { client.told().await });
    }
    let first = asking.join_next().await.expect("some").expect("told");
    assert_eq!(first, (vec![], TOO_LONG.to_owned()));
    drop(memory.expect("all of it"));
    let mut refused = 1;
    while let Some(answer) = asking.join_next().await {
        let (told, answer) = answer.expect("told");
        if answer == TOO_LONG {
            refused += 1;
            continue;
        }
        assert_eq!(answer, "OK Done");
        assert_eq!(numbers_in(&told[0]), MESSAGES);
    }
    // Had they waited in the search, all would be. A busy machine takes too long
    // for one of them now and then.
    assert!(refused <= IMAP_SESSIONS_PER_ACCOUNT_MAX / 2, "{refused}");
}

/// Clients that do not read what they are told in order, of many accounts, keep
/// the long orders of another one waiting, and nothing else of it.
#[tokio::test]
async fn the_orders_of_some_accounts_leave_room_for_the_others() {
    const PLACES: usize = 3;
    const OTHERS: usize = IMAP_ORDERS_PLACES_MAX / PLACES;
    let users: Vec<_> = (1..=OTHERS as u64 + 5).collect();
    let site = Site::of(&users).await;
    for user in &users {
        site.mail.fill(account(*user), "Archive", 50_000).await;
    }
    let whole = "THREAD REFERENCES UTF-8 ALL";
    let mut stalled = Vec::new();
    for user in &users[..OTHERS] {
        let mut client = site.client_in(*user, "Archive").await;
        client.stall(whole).await;
        stalled.push(client);
    }
    let mut waiting = JoinSet::new();
    for user in &users[OTHERS..] {
        let mut client = site.client_in(*user, "Archive").await;
        client.send(whole).await;
        client.assert_waits().await;
        waiting.spawn(async move {
            client.begin(whole).await;
            client
        });
    }
    let last = *users.last().expect("some");
    let mut client = site.client_in(last, "Archive").await;
    let few = SESSION_WRITE_BUFFER_BYTES / 2;
    let told = client
        .hear_soon(&format!("SORT (DATE) UTF-8 1:{few}"))
        .await;
    assert_eq!(numbers_in(&told), few);
    client.hear_soon(&search_with(1)).await;
    let message = vec![b'x'; 3_000_000];
    let upload = timeout(SOON, client.append("APPEND INBOX", &message)).await;
    let (_, answer) = upload.expect("there is a place");
    assert!(answer.starts_with("OK "), "{answer}");
    // Each has its turn once another has read: whoever was the first to have its
    // search done, which is not always the first that asked.
    while !waiting.is_empty() {
        assert!(
            waiting.try_join_next().is_none(),
            "one had no place to have"
        );
        let mut read = stalled.remove(0);
        assert_eq!(read.told().await.1, "OK Done");
        let next = timeout(SOON, waiting.join_next()).await.expect("a turn");
        stalled.push(next.expect("one that waits").expect("told"));
    }
}

/// What changed is told after an order, with nothing held any more.
#[tokio::test]
async fn an_order_that_was_told_holds_no_place_while_the_changes_wait() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 50_000).await;
    let mut stalled = Vec::new();
    for _ in 0..2 {
        stalled.push(site.client_in(USER, "Archive").await);
    }
    let mut client = site.client_in(USER, "Archive").await;
    client.hear("STORE 1:5000 +FLAGS.SILENT (x)").await;
    for client in &mut stalled {
        client.send("SORT (SIZE) UTF-8 ALL").await;
        assert_eq!(numbers_in(&client.response().await), 50_000);
        while !client.response().await.starts_with("* 1 FETCH ") {}
    }
    let whole = search_with(IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX);
    client.hear_soon(&whole).await;
}

/// The Mailbox another session deleted is no longer selected, as for a search.
#[tokio::test]
async fn an_order_in_a_mailbox_that_was_deleted_ends_its_selection() {
    let site = Site::open().await;
    let mut other = site.client().await;
    let mut said = Vec::new();
    for command in [
        "SEARCH ALL",
        "SORT (DATE) UTF-8 ALL",
        "THREAD REFERENCES UTF-8 ALL",
        "UID SORT (DATE) KOI8-R ALL",
    ] {
        other.hear("CREATE x").await;
        let mut client = site.client_in(USER, "x").await;
        other.hear("DELETE x").await;
        let mut answers = Vec::new();
        for _ in 0..3 {
            answers.push(client.say(command).await.1);
        }
        // The first one is answered before the session looks at what changed.
        said.push(answers.split_off(1));
    }
    let deleted = "NO [NONEXISTENT] The selected Mailbox was deleted";
    let expected = [deleted, "BAD No Mailbox is selected"];
    assert!(said.iter().all(|answers| *answers == expected), "{said:?}");
}

/// A session that ends while it tells an order says nothing that is taken for
/// the rest of it.
#[tokio::test]
async fn nothing_is_said_in_the_middle_of_an_order() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 20_000).await;
    for (command, whole) in [
        (
            "SORT (SIZE) UTF-8 ALL",
            (1..=20_000).fold("* SORT".to_owned(), |line, number| {
                format!("{line} {number}")
            }),
        ),
        (
            "THREAD REFERENCES UTF-8 ALL",
            (1..=20_000).fold("* THREAD ".to_owned(), |line, number| {
                format!("{line}({number})")
            }),
        ),
    ] {
        let mut client = site.client().await;
        client.hear("SELECT Archive").await;
        client.send(command).await;
        let mut heard = vec![client.stream.read_u8().await.expect("it began")];
        for grant in &*site.stage.accounts.grants.lock().expect("not poisoned") {
            grant.cancel();
        }
        client.stream.read_to_end(&mut heard).await.expect("read");
        client.session.await.expect("no panic");
        let heard = String::from_utf8(heard).expect("text");
        assert!(heard.len() < whole.len(), "{command}: it was told already");
        assert!(whole.starts_with(&heard), "{command}: {heard}");
    }
}

/// Every order waits for its memory and for its places, and ends with its
/// session or in time.
#[tokio::test]
async fn an_order_that_waits_ends() {
    for command in ["SORT (DATE) UTF-8 ALL", "THREAD REFERENCES UTF-8 ALL"] {
        for waits_for_places in [false, true] {
            for is_stop in [false, true] {
                // A busy machine is too late to see it now and then.
                let mut ends = false;
                for _ in 0..10 {
                    ends = ends_while_it_waits(command, waits_for_places, is_stop).await;
                    if ends {
                        break;
                    }
                }
                assert!(ends, "{command}, {waits_for_places}, {is_stop}");
            }
        }
    }
}

/// Whether an order ends with its session before it has what it waits for: its
/// places or its memory.
async fn ends_while_it_waits(command: &str, waits_for_places: bool, is_stop: bool) -> bool {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 50_000).await;
    let mut client = site.client_in(USER, "Archive").await;
    let mut stalled = Vec::new();
    let mut memory = None;
    if waits_for_places {
        for _ in 0..2 {
            let mut client = site.client_in(USER, "Archive").await;
            client.stall("SORT (SIZE) UTF-8 ALL").await;
            stalled.push(client);
        }
    } else {
        let all = SearchMemory::take(&*site.stage.delivery, u64::MAX).await;
        memory = Some(all.expect("all of it"));
        assert_eq!(client.ask(command).await, TOO_LONG);
    }
    client.send(command).await;
    if !client.waits_still().await {
        return false;
    }
    if waits_for_places {
        // Its search is over once the memory of all searches is free: from then on
        // it waits for places, and for nothing else.
        let all = SearchMemory::take(&*site.stage.delivery, u64::MAX).await;
        drop(all.expect("all of it"));
        if !client.waits_still().await {
            return false;
        }
    }
    if is_stop {
        site.stage.goodbye.cancel();
    } else {
        // That of the client alone: the others keep their places.
        site.stage.accounts.grants.lock().expect("not poisoned")[0].cancel();
    }
    let told = timeout(SOON, client.response()).await;
    // At a stop the others go too, a while later, and leave their places.
    let has_none = stalled.iter().all(|other| !other.session.is_finished());
    drop(memory);
    match told {
        // The memory did not come before the time of the search was over.
        Ok(told) if told == format!("t {TOO_LONG}") => false,
        Ok(told) => {
            assert!(told.starts_with("* BYE "), "{told}");
            has_none
        }
        Err(_) => false,
    }
}
