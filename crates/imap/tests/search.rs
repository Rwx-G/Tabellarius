//! What clients find of the messages of a Mailbox, and what they are told.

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
    IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX, IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES,
    IMAP_SEARCH_MAX_BYTES, IMAP_SEARCH_RANGE_BYTES, IMAP_SESSIONS_PER_ACCOUNT_MAX,
    MAIL_PAGE_MESSAGES_MAX, SEARCH_DEADLINE, SESSION_WRITE_BUFFER_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const OTHER: u64 = 8;
/// How long who waits for nobody may take, on a machine that does the rest of
/// the tests too.
const SOON: Duration = Duration::from_secs(20);
/// How often something is tried that the time of a search ends as well, before a
/// busy machine did it now and then: a fault is there each time.
const TRIES: usize = 5;

const NOTHING: [&str; 0] = [];

/// Has a type: other crates of the build let a number be compared to more.
const NO_MAIL: [u32; 0] = [];

/// A site whose INBOX has a message for each of `mails`, and a client that
/// selected it.
async fn with(mails: &[&str]) -> (Site, Client) {
    let site = Site::open().await;
    let mut client = site.client().await;
    for mail in mails {
        add(&mut client, "INBOX", mail).await;
    }
    client.hear("SELECT INBOX").await;
    (site, client)
}

/// Adds a message the way clients do: its text is indexed.
async fn add(client: &mut Client, mailbox: &str, mail: &str) {
    let mail = mail.replace('\n', "\r\n");
    let (_, answer) = client
        .append(&format!("APPEND {mailbox}"), mail.as_bytes())
        .await;
    assert!(answer.starts_with("OK "), "{answer}");
}

/// The numbers `command` finds, which is a SEARCH without RETURN.
async fn find(client: &mut Client, command: &str) -> Vec<u32> {
    let told = client.hear(command).await;
    let [told] = &told[..] else {
        panic!("{command}: {told:?}");
    };
    let numbers = told.strip_prefix("* SEARCH").expect("a result");
    let numbers = numbers.split(' ').skip(1);
    numbers
        .map(|text| text.parse().expect("a number"))
        .collect()
}

/// A site with `count` messages in INBOX that have no text, whose UIDs are not
/// their numbers: the first three are gone.
async fn with_some(count: usize) -> (Site, Client) {
    let site = Site::open().await;
    let messages = vec![&[][..]; count + 3];
    site.mail.append(user(), "INBOX", &messages).await;
    let mut client = site.reader(USER).await;
    client.hear("UID STORE 1:3 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    (site, client)
}

/// Says that every search of the site waits for its memory until the end of the
/// value.
async fn no_memory(site: &Site) -> impl Sized {
    let delivery = &site.stage.delivery;
    SearchMemory::take(&**delivery, u64::MAX)
        .await
        .expect("all of it")
}

/// A set of `count` ranges, with the first messages of a Mailbox in it.
fn ranges(count: usize) -> String {
    let numbers = (0..count).map(|at| (2 * at + 1).to_string());
    numbers.collect::<Vec<_>>().join(",")
}

#[tokio::test]
async fn messages_are_found_by_what_they_say() {
    let mails = [
        "From: Ana <ana@example.com>\nTo: bob@example.net\nSubject: =?utf-8?q?R=C3=A9union?= x\n\
         Date: Tue, 1 Dec 2026 10:00:00 +0000\nList-Id: <news.example.org>\n\nLe caf\u{e9} est pr\u{ea}t.\n",
        "From: bob@example.net\nTo: ana@example.com\nCc: carol@example.org\nSubject: Coffee\n\
         Date: Wed, 2 Dec 2026 10:00:00 +0000\n\nThe cafe opens at noon.\n",
        "From: carol@example.org\nSubject: Nothing\n\nMore words here, and some more of them.\n",
    ];
    let (_site, mut client) = with(&mails).await;
    for (keys, expected) in [
        ("ALL", &[1, 2, 3][..]),
        // Whatever the accents and the case, on either side.
        ("SUBJECT reunion", &[1]),
        ("CHARSET UTF-8 SUBJECT \"R\u{c9}UNION\"", &[1]),
        ("BODY cafe", &[1, 2]),
        ("BODY \"caf\u{e9}\"", &[1, 2]),
        ("CHARSET US-ASCII TEXT coffee", &[2]),
        ("TEXT ana@example.com", &[1, 2]),
        ("FROM ana", &[1]),
        ("TO ana", &[2]),
        ("CC carol", &[2]),
        ("BCC carol", &[]),
        ("HEADER List-Id news", &[1]),
        ("HEADER List-Id \"\"", &[1]),
        ("HEADER X-None \"\"", &[]),
        ("SENTON 1-Dec-2026", &[1]),
        ("SENTSINCE 2-Dec-2026 SENTBEFORE 3-Dec-2026", &[2]),
        ("LARGER 100 SMALLER 175", &[2]),
        ("NOT BODY cafe", &[3]),
        ("OR FROM ana FROM carol", &[1, 3]),
        ("NOT (OR FROM ana FROM carol)", &[2]),
        ("2:3 FROM carol", &[3]),
    ] {
        let found = find(&mut client, &format!("SEARCH {keys}")).await;
        assert_eq!(found, expected, "{keys}");
    }
}

#[tokio::test]
async fn messages_are_found_by_their_flags() {
    let (_site, mut client) = with_some(4).await;
    client
        .hear("STORE 1 +FLAGS.SILENT (\\Seen $Forwarded)")
        .await;
    client.hear("STORE 2 +FLAGS.SILENT (\\Deleted Work)").await;
    client
        .hear("STORE 3 +FLAGS.SILENT (\\Flagged \\Draft)")
        .await;
    for (keys, expected) in [
        ("SEEN", &[1][..]),
        ("UNSEEN", &[2, 3, 4]),
        ("DELETED", &[2]),
        ("UNDELETED UNFLAGGED", &[1, 4]),
        ("DRAFT FLAGGED", &[3]),
        ("KEYWORD work", &[2]),
        ("UNKEYWORD WORK", &[1, 3, 4]),
        ("KEYWORD $forwarded", &[1]),
        // The store keeps the flags by such names, which no client is told.
        ("KEYWORD $seen", &[]),
        ("UNKEYWORD $seen", &[1, 2, 3, 4]),
        // SELECT says that none is recent.
        ("RECENT", &[]),
        ("NEW", &[]),
        ("OLD", &[1, 2, 3, 4]),
        ("NOT RECENT", &[1, 2, 3, 4]),
    ] {
        let found = find(&mut client, &format!("SEARCH {keys}")).await;
        assert_eq!(found, expected, "{keys}");
    }
}

#[tokio::test]
async fn messages_are_found_by_their_numbers() {
    // Their UIDs are 4 to 8.
    let (site, mut client) = with_some(5).await;
    for (keys, numbers) in [
        ("1", &[1][..]),
        ("*", &[5]),
        ("4:*", &[4, 5]),
        // It reaches from the last one up to 9.
        ("9:*", &[5]),
        ("9", &[]),
        ("4:4294967295", &[4, 5]),
        ("UID 5", &[2]),
        ("UID 1:5", &[1, 2]),
        ("UID 7:*", &[4, 5]),
        ("UID 100:*", &[5]),
        ("UID *", &[5]),
        ("UID 1:4294967295", &[1, 2, 3, 4, 5]),
        ("UID 100", &[]),
        ("NOT 2:4", &[1, 5]),
        ("NOT UID 5", &[1, 3, 4, 5]),
        ("OR 1 UID 8", &[1, 5]),
    ] {
        let found = find(&mut client, &format!("SEARCH {keys}")).await;
        assert_eq!(found, numbers, "{keys}");
        let uids: Vec<_> = numbers.iter().map(|number| number + 3).collect();
        let found = find(&mut client, &format!("UID SEARCH {keys}")).await;
        assert_eq!(found, uids, "{keys}");
    }
    // In a Mailbox without any, `*` is that of no message.
    client.hear("SELECT Archive").await;
    for keys in ["ALL", "1", "*", "1:*", "UID *", "UID 1:*"] {
        assert_eq!(
            find(&mut client, &format!("SEARCH {keys}")).await,
            NO_MAIL,
            "{keys}"
        );
    }
    drop(site);
}

#[tokio::test]
async fn a_client_is_told_what_it_asks_for() {
    let (_site, mut client) = with_some(9).await;
    client.hear("STORE 2:4,6,8:9 +FLAGS.SILENT (\\Seen)").await;
    for (command, expected) in [
        ("SEARCH RETURN () SEEN", "ALL 2:4,6,8:9"),
        ("SEARCH RETURN (ALL) 9:*", "ALL 9"),
        ("UID SEARCH RETURN () SEEN", "UID ALL 5:7,9,11:12"),
        ("SEARCH RETURN (MIN) SEEN", "MIN 2"),
        ("SEARCH RETURN (MAX) SEEN", "MAX 9"),
        (
            "uid search return (count max min) SEEN",
            "UID MIN 5 MAX 12 COUNT 6",
        ),
        (
            "SEARCH RETURN (MIN MAX COUNT ALL SAVE) SEEN",
            "MIN 2 MAX 9 COUNT 6 ALL 2:4,6,8:9",
        ),
        ("SEARCH RETURN (COUNT) UID 1", "COUNT 0"),
    ] {
        let told = client.hear(command).await;
        let expected = format!("* ESEARCH (TAG \"t\") {expected}");
        assert_eq!(told, [expected], "{command}");
    }
    // Of no message there is no number to tell.
    let told = client.hear("UID SEARCH RETURN (MIN MAX ALL) 77").await;
    assert_eq!(told, ["* ESEARCH (TAG \"t\") UID"]);
    assert_eq!(client.hear("SEARCH RETURN (SAVE) SEEN").await, NOTHING);
}

/// The UIDs of messages that follow one another may not: no range of them says
/// there are others between.
#[tokio::test]
async fn a_range_of_uids_has_no_other_between() {
    let (_site, mut client) = with_some(6).await;
    client.hear("STORE 3 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    let told = client.hear("UID SEARCH RETURN () ALL").await;
    assert_eq!(told, ["* ESEARCH (TAG \"t\") UID ALL 4:5,7:9"]);
    let told = client.hear("SEARCH RETURN () ALL").await;
    assert_eq!(told, ["* ESEARCH (TAG \"t\") ALL 1:5"]);
}

#[tokio::test]
async fn a_search_that_cannot_be_made_says_why() {
    let (site, mut client) = with(&["Subject: a\n\nword\n"]).await;
    site.events();
    let asked = |keys: String| format!("SEARCH {keys}");
    for (command, expected) in [
        (
            asked("CHARSET ISO-8859-1 TEXT x".to_owned()),
            "NO [BADCHARSET (US-ASCII UTF-8)] The texts have to be in UTF-8",
        ),
        (
            asked("TEXT \"...\"".to_owned()),
            "NO [CANNOT] A text to search needs a letter or a digit",
        ),
        (
            asked(vec!["SEEN"; 65].join(" ")),
            "NO [LIMIT] The search asks for too much at once",
        ),
        (
            asked("(".repeat(60_000)),
            "NO [LIMIT] The search asks for too much at once",
        ),
    ] {
        assert_eq!(client.ask(&command).await, expected);
    }
    assert_eq!(site.events(), [Event::SearchTooCostly; 2]);
    for malformed in ["BEFORE 31-Feb-2026", "RETURN (NEVER) ALL", "MODSEQ ALL"] {
        let answer = client.ask(&asked(malformed.to_owned())).await;
        assert!(answer.starts_with("BAD "), "{malformed}: {answer}");
    }
    assert_eq!(client.ask("CLOSE").await, "OK Done");
    let answer = client.ask("SEARCH ALL").await;
    assert_eq!(answer, "BAD No Mailbox is selected");
}

#[tokio::test]
async fn no_charset_is_named_where_all_is_utf8() {
    let (_site, mut client) = with(&["Subject: =?utf-8?q?=C3=A9t=C3=A9?=\n\nword\n"]).await;
    client.hear("SEARCH RETURN (SAVE) ALL").await;
    client.hear("ENABLE UTF8=ACCEPT").await;
    let answer = client.ask("SEARCH RETURN (SAVE) CHARSET UTF-8 NEW").await;
    let expected = "BAD No CHARSET is named once UTF8=ACCEPT is enabled";
    assert_eq!(answer, expected);
    // A command that is no command changes nothing.
    assert_eq!(find(&mut client, "SEARCH $").await, [1]);
    assert_eq!(
        find(&mut client, "SEARCH SUBJECT \"\u{e9}t\u{e9}\"").await,
        [1]
    );
}

#[tokio::test]
async fn a_text_is_read_wherever_it_is_in_a_literal() {
    let (_site, mut client) =
        with(&["Subject: one two\n\nword\n", "Subject: three\n\nword\n"]).await;
    let keys = "CHARSET {5+}\r\nUTF-8 OR (SUBJECT {7+}\r\none two) HEADER {7+}\r\nSubject {5+}\r\nthree 1:*";
    assert_eq!(find(&mut client, &format!("SEARCH {keys}")).await, [1, 2]);
}

/// What another client changes meanwhile is told after, and not in the middle of
/// what this one asks (RFC 3501, section 7.4.1).
#[tokio::test]
async fn a_client_is_told_of_the_messages_it_knows_by_the_numbers_it_knows() {
    let (site, mut client) = with_some(5).await;
    let mut other = site.reader(USER).await;
    other.hear("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    site.mail.append(user(), "INBOX", &[&[]]).await;
    // The message that went is found no more; those after it keep their numbers
    // until the client may hear of it, and the one that came is not known.
    let (told, answer) = client.say("SEARCH ALL").await;
    assert_eq!(
        (told[0].as_str(), answer.as_str()),
        (
            "* SEARCH 1 3 4 5",
            "OK [EXPUNGEISSUED] Done, without the messages that have been deleted"
        )
    );
    assert!(
        !told.iter().any(|told| told.ends_with("EXPUNGE")),
        "{told:?}"
    );
    // By UID it may hear of all that.
    let (told, answer) = client.say("UID SEARCH ALL").await;
    assert_eq!(
        (told[0].as_str(), answer.as_str()),
        ("* SEARCH 4 6 7 8 9", "OK Done")
    );
    assert!(told.contains(&"* 2 EXPUNGE".to_owned()), "{told:?}");
    let told = client.hear("NOOP").await;
    assert!(
        !told.iter().any(|told| told.ends_with("EXPUNGE")),
        "{told:?}"
    );
    assert_eq!(find(&mut client, "SEARCH ALL").await, [1, 2, 3, 4, 5]);
}

/// Those that came and went without the client are nothing to it, however many
/// they are.
#[tokio::test]
async fn a_client_is_told_that_messages_it_knows_are_gone() {
    let (site, mut client) = with_some(2).await;
    let mut other = site.reader(USER).await;
    let unknown = vec![&[] as &[&str]; MAIL_PAGE_MESSAGES_MAX];
    for some in unknown.chunks(100) {
        site.mail.append(user(), "INBOX", some).await;
    }
    other.hear("NOOP").await;
    other.hear("STORE 3:* +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    let (told, answer) = client.say("SEARCH ALL").await;
    assert_eq!(
        (told[0].as_str(), answer.as_str()),
        ("* SEARCH 1 2", "OK Done")
    );
    other.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    let (told, answer) = client.say("SEARCH RETURN (ALL) ALL").await;
    assert!(told[0].ends_with(" ALL 2"), "{told:?}");
    assert!(answer.starts_with("OK [EXPUNGEISSUED] "), "{answer}");
}

/// `*` is the last message there is, which the client may not know of: it names
/// none it does not mean.
#[tokio::test]
async fn the_last_uid_is_that_of_the_mailbox() {
    for (keys, found) in [
        ("UID 6:*", ""),
        ("NOT UID 6:*", " 1 2"),
        ("OR UID 6:* DRAFT", ""),
        ("OR DRAFT UID 6:*", ""),
        ("(UID 6:* ALL)", ""),
    ] {
        let (site, mut client) = with_some(2).await;
        // It is the last one, and the client is not told of it before.
        site.mail.append(user(), "INBOX", &[&[]]).await;
        let (told, _) = client.say(&format!("SEARCH {keys}")).await;
        assert_eq!(told[0], format!("* SEARCH{found}"), "{keys}");
    }
}

#[tokio::test]
async fn a_saved_result_is_named_by_any_command() {
    let (site, mut client) = with_some(6).await;
    // Nothing is saved at first, and a command may name none.
    assert_eq!(client.hear("FETCH $ UID").await, NOTHING);
    assert_eq!(find(&mut client, "SEARCH $").await, NO_MAIL);
    client.hear("STORE 2,4:5 +FLAGS.SILENT (\\Flagged)").await;
    client.hear("SEARCH RETURN (SAVE) FLAGGED").await;
    let fetched = |numbers: &[u32]| -> Vec<String> {
        let line = |number| format!("* {number} FETCH (UID {})", number + 3);
        numbers.iter().map(line).collect()
    };
    assert_eq!(client.hear("FETCH $ UID").await, fetched(&[2, 4, 5]));
    assert_eq!(client.hear("UID FETCH $ UID").await, fetched(&[2, 4, 5]));
    assert_eq!(client.hear("FETCH 1:2,$ UID").await, fetched(&[1, 2, 4, 5]));
    assert_eq!(find(&mut client, "SEARCH NOT $").await, [1, 3, 6]);
    assert_eq!(find(&mut client, "UID SEARCH UID $ 4:*").await, [7, 8]);
    // Of what was saved, into what is saved.
    client.hear("SEARCH RETURN (SAVE) $ NOT 2").await;
    assert_eq!(client.hear("FETCH $ UID").await, fetched(&[4, 5]));
    // One without SAVE changes nothing of it.
    client.hear("SEARCH RETURN (COUNT) ALL").await;
    client.hear("STORE $ +FLAGS.SILENT (\\Deleted)").await;
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    let (_, copied) = client.say("COPY $ Archive").await;
    assert!(copied.contains(" 7:8 1:2]"), "{copied}");
    // And not the first one, which is marked too.
    let told = client.hear("UID EXPUNGE $").await;
    assert_eq!(told, ["* 5 EXPUNGE", "* 4 EXPUNGE"]);
    assert_eq!(client.hear("FETCH $ UID").await, NOTHING);
    client.hear("SEARCH RETURN (SAVE) 2").await;
    let (told, _) = client.say("MOVE $ Archive").await;
    assert_eq!(told.last().map(String::as_str), Some("* 2 EXPUNGE"));
    drop(site);
}

/// The table of RFC 5182, section 2.4, and what leaves nothing saved.
#[tokio::test]
async fn what_is_saved_follows_the_search_the_mailbox_and_its_messages() {
    let (site, mut client) = with_some(6).await;
    for (options, expected) in [
        ("SAVE", &[2, 3, 4, 5][..]),
        ("SAVE MIN", &[2]),
        ("SAVE MAX", &[5]),
        ("SAVE MIN MAX", &[2, 5]),
        ("SAVE MIN COUNT", &[2, 3, 4, 5]),
        ("SAVE MIN ALL", &[2, 3, 4, 5]),
    ] {
        client.hear(&format!("SEARCH RETURN ({options}) 2:5")).await;
        assert_eq!(find(&mut client, "SEARCH $").await, expected, "{options}");
    }
    // Others go, before it and in it: it stands for the same messages.
    let mut other = site.reader(USER).await;
    other.hear("STORE 1,3 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    client.hear("NOOP").await;
    assert_eq!(find(&mut client, "UID SEARCH $").await, [5, 7, 8]);
    assert_eq!(find(&mut client, "SEARCH $").await, [1, 2, 3]);

    // One that is refused leaves nothing, and one that is malformed leaves what
    // there was (section 2.1).
    let answer = client.ask("SEARCH RETURN (SAVE) MODSEQ -5").await;
    assert!(answer.starts_with("BAD "), "{answer}");
    assert_eq!(find(&mut client, "SEARCH $").await, [1, 2, 3]);
    for refused in [
        "CHARSET X ALL".to_owned(),
        "TEXT \"-\"".to_owned(),
        "(".repeat(99),
    ] {
        client.hear("SEARCH RETURN (SAVE) ALL").await;
        let answer = client.ask(&format!("SEARCH {refused}")).await;
        assert!(answer.starts_with("NO "), "{answer}");
        assert_eq!(find(&mut client, "SEARCH $").await, [1, 2, 3, 4]);
        let answer = client.ask(&format!("SEARCH RETURN (SAVE) {refused}")).await;
        assert!(answer.starts_with("NO "), "{answer}");
        assert_eq!(find(&mut client, "SEARCH $").await, NO_MAIL, "{refused}");
    }
    client.hear("SEARCH RETURN (SAVE) ALL").await;
    client.hear("SELECT INBOX").await;
    assert_eq!(find(&mut client, "SEARCH $").await, NO_MAIL);
}

/// The MODSEQ of each message of the selected Mailbox, in order.
async fn modseqs(client: &mut Client) -> Vec<u64> {
    let told = client.hear("FETCH 1:* (MODSEQ)").await;
    let modseqs = told.iter().filter_map(|line| {
        let (_, modseq) = line.split_once("FETCH (MODSEQ (")?;
        modseq.strip_suffix("))")?.parse().ok()
    });
    modseqs.collect()
}

/// RFC 7162, sections 3.1.5, 3.1.6 and 3.1.10, and RFC 4731, section 3.2.
#[tokio::test]
async fn messages_are_found_by_when_they_changed() {
    let (site, mut client) = with_some(6).await;
    let mut other = site.reader(USER).await;
    // Neither the first nor the last found changed last.
    for number in [4, 2, 5] {
        other
            .hear(&format!("STORE {number} +FLAGS.SILENT (\\Seen)"))
            .await;
    }
    other.hear("STORE 4 +FLAGS.SILENT (\\Flagged)").await;
    let of = modseqs(&mut other).await;
    client.hear("ENABLE CONDSTORE").await;
    client.hear("NOOP").await;
    let (second, fourth, fifth) = (of[1], of[3], of[4]);
    assert!(second < fifth && fifth < fourth);
    for (command, expected) in [
        (
            format!("SEARCH MODSEQ {second}"),
            format!("SEARCH 2 4 5 (MODSEQ {fourth})"),
        ),
        (
            format!("UID SEARCH MODSEQ \"/flags/\\\\draft\" all {fifth}"),
            format!("SEARCH 7 8 (MODSEQ {fourth})"),
        ),
        // Whatever is found, by whichever condition.
        (
            format!("SEARCH NOT MODSEQ {second}"),
            format!("SEARCH 1 3 6 (MODSEQ {})", of[5]),
        ),
        (
            format!("SEARCH OR 1 MODSEQ {fourth}"),
            format!("SEARCH 1 4 (MODSEQ {fourth})"),
        ),
        (
            format!("SEARCH MODSEQ {second} 1:3"),
            format!("SEARCH 2 (MODSEQ {second})"),
        ),
        (
            "SEARCH MODSEQ 0".to_owned(),
            format!("SEARCH 1 2 3 4 5 6 (MODSEQ {fourth})"),
        ),
        (format!("SEARCH MODSEQ {}", fourth + 1), "SEARCH".to_owned()),
        (
            "SEARCH MODSEQ 18446744073709551615".to_owned(),
            "SEARCH".to_owned(),
        ),
        ("SEARCH SEEN".to_owned(), "SEARCH 2 4 5".to_owned()),
        (
            format!("SEARCH RETURN () MODSEQ {second}"),
            format!("ESEARCH (TAG \"t\") ALL 2,4:5 MODSEQ {fourth}"),
        ),
        (
            format!("SEARCH RETURN (MIN) MODSEQ {second}"),
            format!("ESEARCH (TAG \"t\") MIN 2 MODSEQ {second}"),
        ),
        (
            format!("UID SEARCH RETURN (MAX) MODSEQ {second}"),
            format!("ESEARCH (TAG \"t\") UID MAX 8 MODSEQ {fifth}"),
        ),
        (
            format!("SEARCH RETURN (MIN MAX) MODSEQ {second}"),
            format!("ESEARCH (TAG \"t\") MIN 2 MAX 5 MODSEQ {fifth}"),
        ),
        (
            format!("SEARCH RETURN (MIN COUNT) MODSEQ {second}"),
            format!("ESEARCH (TAG \"t\") MIN 2 COUNT 3 MODSEQ {fourth}"),
        ),
        (
            format!("SEARCH RETURN (MIN COUNT) MODSEQ {}", fourth + 1),
            "ESEARCH (TAG \"t\") COUNT 0".to_owned(),
        ),
        (
            "SEARCH RETURN (COUNT) SEEN".to_owned(),
            "ESEARCH (TAG \"t\") COUNT 3".to_owned(),
        ),
    ] {
        let told = client.hear(&command).await;
        assert_eq!(told, [format!("* {expected}")], "{command}");
    }
}

/// The MODSEQ is that of what the client is told, not of what it does not know.
#[tokio::test]
async fn the_modseq_of_a_message_not_told_of_yet_is_not_given() {
    let (site, mut client) = with_some(2).await;
    let known = modseqs(&mut client).await;
    let highest = known.iter().max().expect("some");
    site.mail.append(user(), "INBOX", &[&[]]).await;
    let told = client.hear("SEARCH MODSEQ 1").await;
    assert_eq!(told[0], format!("* SEARCH 1 2 (MODSEQ {highest})"));
    assert_eq!(told[1], "* 3 EXISTS");
}

#[tokio::test]
async fn what_left_while_the_client_waited_is_not_found() {
    for awareness in ["", "ENABLE CONDSTORE", "ENABLE QRESYNC"] {
        let (site, mut client) = with_some(5).await;
        if !awareness.is_empty() {
            client.hear(awareness).await;
        }
        client.hear("SEARCH RETURN (SAVE) 2:5").await;
        client.send("IDLE").await;
        assert_eq!(client.response().await, "+ Idling");
        let mut other = site.reader(USER).await;
        other.hear("STORE 1,3 +FLAGS.SILENT (\\Deleted)").await;
        other.hear("EXPUNGE").await;
        let mut gone = 0;
        while gone < 2 {
            let told = client.response().await;
            gone += usize::from(told.ends_with(" EXPUNGE"));
            if told.starts_with("* VANISHED ") {
                gone += told.split([',', ' ']).skip(2).count();
            }
        }
        client.stream.write_all(b"DONE\r\n").await.expect("sent");
        assert_eq!(client.told().await.1, "OK Done");
        // It knows of them: the numbers are the new ones, without a warning.
        let (told, answer) = client.say("SEARCH ALL").await;
        assert_eq!(
            (&told[..], &answer[..]),
            (&["* SEARCH 1 2 3".to_owned()][..], "OK Done")
        );
        assert_eq!(
            find(&mut client, "SEARCH $").await,
            [1, 2, 3],
            "{awareness}"
        );
        assert_eq!(find(&mut client, "UID SEARCH $").await, [5, 7, 8]);
        assert_eq!(find(&mut client, "UID SEARCH NOT $").await, NO_MAIL);
    }
}

/// A Mailbox that is selected again starts without a saved result, whatever
/// the client knew of it (RFC 5182, section 2.1).
#[tokio::test]
async fn nothing_is_saved_once_a_client_came_back() {
    let (site, mut client) = with_some(5).await;
    client.hear("ENABLE QRESYNC").await;
    let mut other = site.reader(USER).await;
    let known = modseqs(&mut other).await;
    let known = known.iter().max().expect("some");
    let told = other.hear("SELECT INBOX").await;
    let validity = told.iter().find_map(|line| {
        let (_, validity) = line.split_once("[UIDVALIDITY ")?;
        validity.split_once(']')
    });
    let (validity, _) = validity.expect("told");
    client.hear("SEARCH RETURN (SAVE) ALL").await;
    assert_eq!(find(&mut client, "SEARCH $").await, [1, 2, 3, 4, 5]);
    other.hear("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    let told = client
        .hear(&format!("SELECT INBOX (QRESYNC ({validity} {known}))"))
        .await;
    // The first three left before what it knew last changed too.
    let vanished = "* VANISHED (EARLIER) 1:3,5".to_owned();
    assert!(told.contains(&vanished), "{told:?}");
    assert_eq!(find(&mut client, "SEARCH $").await, NO_MAIL);
    assert_eq!(find(&mut client, "SEARCH ALL").await, [1, 2, 3, 4]);
    assert_eq!(client.hear("FETCH $ (UID)").await, NOTHING);
}

/// The records of what left are not kept for ever, and a session may be open
/// for longer.
#[tokio::test]
async fn a_search_by_number_warns_of_what_left_without_a_record_of_it() {
    let (site, mut client) = with_some(5).await;
    let mut other = site.reader(USER).await;
    other.hear("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    other.hear("EXPUNGE").await;
    let pruned = site.mail.store.prune_changes(user(), 4_102_444_800_000);
    pruned.await.expect("pruned");
    let (told, answer) = client.say("SEARCH ALL").await;
    assert_eq!(told[0], "* SEARCH 1 3 4 5");
    assert!(answer.starts_with("OK [EXPUNGEISSUED] "), "{answer}");
}

/// The client knows of messages that are no more, and finds out with the next
/// command that may tell it.
#[tokio::test]
async fn a_search_by_number_in_a_mailbox_that_was_deleted_warns_of_it() {
    let site = Site::open().await;
    let (mut client, mut other) = (site.client().await, site.client().await);
    for (messages, expected) in [(0, "OK Done"), (2, "OK [EXPUNGEISSUED] ")] {
        other.hear("CREATE a").await;
        if messages > 0 {
            let messages = vec![&[][..]; messages];
            site.mail.append(user(), "a", &messages).await;
        }
        client.hear("SELECT a").await;
        other.hear("DELETE a").await;
        let (told, answer) = client.say("SEARCH ALL").await;
        assert_eq!(told[0], "* SEARCH");
        assert!(answer.starts_with(expected), "{messages}: {answer}");
        client.say("NOOP").await;
    }
}

/// They are found in the order they came to the account in, which is not that
/// of their UIDs once they were moved.
#[tokio::test]
async fn each_message_has_its_own_modseq_in_whatever_order_it_came() {
    let (_site, mut client) = with_some(3).await;
    for number in [3, 2, 1] {
        client.hear(&format!("MOVE {number} Archive")).await;
    }
    client.hear("SELECT Archive").await;
    let of = modseqs(&mut client).await;
    assert!(of.is_sorted_by(|one, next| one < next), "{of:?}");
    for (place, modseq) in of.iter().enumerate() {
        let number = place + 1;
        let told = client.hear(&format!("SEARCH {number} MODSEQ 1")).await;
        assert_eq!(told, [format!("* SEARCH {number} (MODSEQ {modseq})")]);
    }
    let told = client.hear("SEARCH RETURN (MIN) MODSEQ 1").await;
    let expected = format!("* ESEARCH (TAG \"t\") MIN 1 MODSEQ {}", of[0]);
    assert_eq!(told, [expected]);
}

/// The room of the saved results is shared: a session without any left has its
/// search refused, and the others keep theirs.
#[tokio::test]
async fn a_result_there_is_no_room_for_is_not_saved() {
    let site = Site::of(&[USER, OTHER]).await;
    // One message more than the share of the account has bits.
    let messages = IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES * 8 + 1;
    site.mail.fill(user(), "Archive", messages as u64).await;
    site.mail.append(user(), "INBOX", &[&[]]).await;
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    let answer = client.ask("SEARCH RETURN (SAVE) 1").await;
    assert_eq!(answer, "NO [NOTSAVED] There is no room to save the result");
    assert_eq!(find(&mut client, "SEARCH $").await, NO_MAIL);
    let told = client.hear("SEARCH RETURN (COUNT) ALL").await;
    assert_eq!(told, [format!("* ESEARCH (TAG \"t\") COUNT {messages}")]);
    // Again and again in a small one: the room of the one before is given back.
    client.hear("SELECT INBOX").await;
    for _ in 0..=IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES / 8 {
        client.hear("SEARCH RETURN (SAVE) $").await;
    }
    client.leave().await;

    // A share that is full has room for another result in place of one.
    let results = 8;
    let messages = IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES * 8 / results;
    site.mail
        .fill(account(OTHER), "Archive", messages as u64)
        .await;
    let mut clients = Vec::new();
    for _ in 0..=results {
        let mut client = Client::connect(&site.stage, OTHER).await;
        client.hear("SELECT Archive").await;
        clients.push(client);
    }
    let (last, others) = clients.split_last_mut().expect("some");
    for _ in 0..2 {
        for client in &mut *others {
            client.hear("SEARCH RETURN (SAVE) 1").await;
        }
    }
    let answer = last.ask("SEARCH RETURN (SAVE) 1").await;
    assert!(answer.starts_with("NO [NOTSAVED] "), "{answer}");
}

/// Nobody finds a message by its words once it is destroyed, whichever command
/// did it, and as long as it is somewhere it keeps them. What is expunged goes to
/// Trash, and what is expunged there is destroyed. The index is looked at
/// itself: a search leaves out what is in no Mailbox.
#[tokio::test]
async fn the_words_of_a_message_go_with_it() {
    let words = ["alpha", "bravo", "charlie", "delta", "echo"];
    let site = Site::open().await;
    let mut client = site.client().await;
    for word in words {
        let mail = format!("Subject: {word}\n\n{word}body\n");
        add(&mut client, "Trash", &mail).await;
    }
    client.hear("SELECT Trash").await;
    let indexed = async |word: &str| -> i64 {
        let database = DatabaseName::Account(user());
        let (words, parts) = (format!("\"{word}body\""), format!("\"{word}\""));
        let count = |index: &str| format!("SELECT count(*) FROM {index} WHERE {index} MATCH ?1");
        let (in_words, in_parts) = (count("search_words"), count("search_parts"));
        let read = site.mail.store.read(database, move |connection| {
            let words: i64 = connection.query_row(&in_words, [words], |row| row.get(0))?;
            let parts: i64 = connection.query_row(&in_parts, [parts], |row| row.get(0))?;
            Ok(words + parts)
        });
        read.await.expect("read")
    };
    let mut found = Vec::new();
    for word in words {
        found.push(indexed(word).await);
    }
    assert_eq!(found, [2; 5]);

    client.hear("CREATE Trash/Doomed").await;
    client.hear("COPY 1 Archive").await;
    client.hear("MOVE 4 Trash/Doomed").await;
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    // The copy is the same message.
    assert_eq!(indexed("alpha").await, 2);
    assert_eq!(find(&mut client, "SEARCH TEXT alphabody").await, NO_MAIL);
    client.hear("STORE 1:2 +FLAGS.SILENT (\\Deleted)").await;
    let told = client.hear("UID EXPUNGE 2").await;
    assert_eq!(told, ["* 1 EXPUNGE"]);
    assert_eq!((indexed("bravo").await, indexed("charlie").await), (0, 2));
    client.hear("CLOSE").await;
    assert_eq!(indexed("charlie").await, 0);
    client.hear("SELECT Trash/Doomed").await;
    assert_eq!(find(&mut client, "SEARCH TEXT deltabody").await, [1]);
    client.hear("UNSELECT").await;
    client.hear("DELETE Trash/Doomed").await;
    assert_eq!(indexed("delta").await, 0);

    client.hear("SELECT Archive").await;
    assert_eq!(find(&mut client, "SEARCH TEXT alphabody").await, [1]);
    client.hear("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    assert_eq!(find(&mut client, "SEARCH TEXT alphabody").await, NO_MAIL);
    client.hear("SELECT Trash").await;
    assert_eq!(find(&mut client, "SEARCH TEXT alphabody").await, [2]);
    client.hear("STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    assert_eq!(indexed("alpha").await, 0);
    assert_eq!(indexed("echo").await, 2);
}

/// Every session of an account asks for much and reads none of it. The other
/// account, and the last session of the first, are answered as if they were
/// alone.
#[tokio::test]
async fn those_who_do_not_read_what_they_found_keep_nobody_waiting() {
    let site = Site::of(&[USER, OTHER]).await;
    for user in [USER, OTHER] {
        site.mail.fill(account(user), "Archive", 20_000).await;
    }
    // Long enough to need a place, and what they find for many writes.
    let search = format!("SEARCH OR ALL {}", ranges(1_000));
    let mut stalled = Vec::new();
    let all_begin = async {
        for _ in 1..IMAP_SESSIONS_PER_ACCOUNT_MAX {
            let mut client = Client::connect(&site.stage, USER).await;
            client.hear("SELECT Archive").await;
            client.send(&search).await;
            let first = client.stream.read_u8().await.expect("it began");
            client.unread.push(first);
            for _ in 0..4 {
                client.send("UID SEARCH ALL").await;
            }
            stalled.push(client);
        }
    };
    timeout(SOON, all_begin).await.expect("none holds a place");
    for user in [OTHER, USER] {
        let answered = async {
            let mut client = Client::connect(&site.stage, user).await;
            client.hear("SELECT Archive").await;
            assert_eq!(find(&mut client, &search).await.len(), 20_000);
        };
        timeout(SOON, answered).await.expect("nobody is waited for");
    }
    // They get the rest once they read.
    let mut client = stalled.pop().expect("some");
    for _ in 0..5 {
        let (told, answer) = client.told().await;
        assert_eq!((told.len(), answer.as_str()), (1, "OK Done"));
    }
}

/// A session that ends while it tells a result says nothing that is taken for
/// the rest of it.
#[tokio::test]
async fn nothing_is_said_in_the_middle_of_a_result() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 20_000).await;
    for (command, whole) in [
        (
            "UID SEARCH ALL",
            (1..=20_000).fold("* SEARCH".to_owned(), |line, uid| format!("{line} {uid}")),
        ),
        (
            "SEARCH RETURN () KEYWORD x",
            format!("* ESEARCH (TAG \"t\") ALL {}", ranges(5_000)),
        ),
    ] {
        let mut client = site.client().await;
        client.hear("SELECT Archive").await;
        let odd = ranges(5_000);
        client.hear(&format!("STORE {odd} +FLAGS.SILENT (x)")).await;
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

/// What is found in a Mailbox of many messages takes places of the account
/// while it is told: only the account runs out of them.
#[tokio::test]
async fn the_results_of_a_large_mailbox_are_in_the_share_of_the_account() {
    let site = Site::of(&[USER, OTHER]).await;
    let messages = SESSION_WRITE_BUFFER_BYTES * 8 + 1;
    site.mail.fill(account(USER), "Archive", messages).await;
    site.mail.fill(account(OTHER), "Archive", messages).await;
    let mut stalled = Vec::new();
    for _ in 0..IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX {
        let mut client = Client::connect(&site.stage, USER).await;
        client.hear("SELECT Archive").await;
        client.send("SEARCH ALL").await;
        let first = client.stream.read_u8().await.expect("it began");
        client.unread.push(first);
        stalled.push(client);
    }
    let count = format!("* ESEARCH (TAG \"t\") COUNT {messages}");
    let answered = async {
        let mut client = Client::connect(&site.stage, OTHER).await;
        client.hear("SELECT Archive").await;
        assert_eq!(
            client.hear("SEARCH RETURN (COUNT) ALL").await,
            [count.as_str()]
        );
    };
    timeout(SOON, answered).await.expect("nobody is waited for");
    let mut last = Client::connect(&site.stage, USER).await;
    last.hear("SELECT Archive").await;
    last.send("SEARCH RETURN (COUNT) ALL").await;
    last.assert_waits().await;
    drop(stalled.pop());
    assert_eq!(
        last.told().await,
        (vec![count.clone()], "OK Done".to_owned())
    );
    // Its place is free as soon as it is told.
    assert_eq!(last.hear("SEARCH RETURN (COUNT) ALL").await, [count]);
}

/// What changed is told after what was found, with nothing held any more.
#[tokio::test]
async fn a_result_that_was_told_holds_no_place_while_the_changes_wait() {
    let site = Site::open().await;
    let messages = SESSION_WRITE_BUFFER_BYTES * 8 + 1;
    site.mail.fill(user(), "Archive", messages).await;
    let mut stalled = Vec::new();
    for _ in 0..IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX {
        let mut client = site.client().await;
        client.hear("SELECT Archive").await;
        stalled.push(client);
    }
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    client.hear("STORE 1:5000 +FLAGS.SILENT (x)").await;
    for client in &mut stalled {
        client.send("SEARCH ALL").await;
        let found = client.response().await;
        assert!(found.ends_with(&format!(" {messages}")));
        while !client.response().await.starts_with("* 1 FETCH ") {}
    }
    let answered = client.hear("SEARCH RETURN (COUNT) ALL");
    let told = timeout(SOON, answered).await.expect("a place is free");
    assert_eq!(told, [format!("* ESEARCH (TAG \"t\") COUNT {messages}")]);
}

/// The sets of a search take room all together, however short they are written:
/// `$` alone may be of thousands of ranges.
#[tokio::test]
async fn the_sets_of_a_search_have_a_bound_together() {
    let site = Site::open().await;
    site.mail.fill(user(), "Archive", 2_000).await;
    let mut client = site.client().await;
    client.hear("SELECT Archive").await;
    let odd = ranges(1_000);
    client.hear(&format!("STORE {odd} +FLAGS.SILENT (x)")).await;
    client.hear("SEARCH RETURN (SAVE) KEYWORD x").await;
    let fit = IMAP_SEARCH_MAX_BYTES / (1_000 * IMAP_SEARCH_RANGE_BYTES);
    // The same sets wherever a key may be, with those that hold them.
    for (key, sets) in [(" $", 1), (" NOT $", 1), (" OR $ $", 2)] {
        for (keys, is_made) in [(fit / sets, true), (fit / sets + 1, false)] {
            let search = format!("SEARCH RETURN (COUNT){}", key.repeat(keys));
            let (told, answer) = client.say(&search).await;
            assert_eq!(answer.starts_with("OK "), is_made, "{search}: {answer}");
            assert_eq!(answer.starts_with("NO [LIMIT] "), !is_made, "{answer}");
            // At once, and not for want of a room that never comes.
            let is_counted = site.events().last() == Some(&Event::SearchTooCostly);
            assert_eq!(is_counted, !is_made);
            let expected = "* ESEARCH (TAG \"t\") COUNT 1000";
            assert_eq!(told.iter().any(|told| told == expected), is_made);
        }
    }
    // The texts take of the same room: each of these is short enough.
    let text = "a".repeat(1_000);
    let left = IMAP_SEARCH_MAX_BYTES - fit * 1_000 * IMAP_SEARCH_RANGE_BYTES;
    let texts = format!(" SUBJECT {text}").repeat(left / text.len() + 1);
    let sets = " $".repeat(fit);
    let answer = client
        .ask(&format!("SEARCH RETURN (COUNT){sets}{texts}"))
        .await;
    assert_eq!(answer, "NO [LIMIT] The search asks for too much at once");
}

/// A session that waits to search ends at once when it has to.
#[tokio::test]
async fn a_search_that_waits_ends_with_its_session() {
    for is_taken_back in [true, false] {
        let mut told = String::new();
        for _ in 0..TRIES {
            let (site, mut client) = with(&["Subject: a\n\nword\n"]).await;
            let _none_is_left = no_memory(&site).await;
            client.send("SEARCH TEXT word").await;
            client.assert_waits().await;
            if is_taken_back {
                for grant in &*site.stage.accounts.grants.lock().expect("not poisoned") {
                    grant.cancel();
                }
            } else {
                site.stage.goodbye.cancel();
            }
            let first = timeout(SOON, client.response()).await;
            told = first.expect("an answer");
            // One that waited for the search would have this answer first.
            if told != format!("t {TOO_LONG}") {
                break;
            }
        }
        assert!(told.starts_with("* BYE "), "{told}");
    }
}

/// One that finds no room in time says so, and the next one is made.
#[tokio::test]
async fn a_search_that_waits_too_long_is_refused() {
    let (site, mut client) = with(&["Subject: a\n\nword\n"]).await;
    let none_is_left = no_memory(&site).await;
    let answer = client.ask("SEARCH TEXT word").await;
    assert_eq!(answer, TOO_LONG);
    drop(none_is_left);
    assert_eq!(find(&mut client, "SEARCH TEXT word").await, [1]);
}

/// The answers of the commands before are not kept until a search is over.
#[tokio::test]
async fn what_was_asked_before_is_told_before_a_search_waits() {
    let (site, mut client) = with(&["Subject: a\n\nword\n"]).await;
    let _none_is_left = no_memory(&site).await;
    for _ in 0..TRIES {
        client.send("FETCH 1 UID\r\nu SEARCH TEXT word").await;
        let told = async {
            assert_eq!(client.response().await, "* 1 FETCH (UID 1)");
            assert_eq!(client.response().await, "t OK Done");
        };
        // Less than the time of a search, by which they would be told as well.
        let is_told = timeout(SEARCH_DEADLINE * 3 / 4, told).await.is_ok();
        if is_told {
            client.assert_waits().await;
            return;
        }
        while !client.response().await.starts_with("u ") {}
    }
    panic!("they were kept until the search was over");
}
