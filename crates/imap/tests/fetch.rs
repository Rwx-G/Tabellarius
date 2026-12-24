//! The messages of a Mailbox as its clients read them: whole, in parts and
//! described, whatever they hold and whoever changes them meanwhile.

#![forbid(unsafe_code)]

mod client;
mod grammar;
#[path = "../../smtp/tests/logs/mod.rs"]
mod logs;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use client::{Client, Site, USER, user};
use grammar::assert_describes;
use tabellarius_delivery::read_message;
use tabellarius_imap::{Event, wire};
use tabellarius_store::{FlagAction, MailboxOp, Partial};
use tabellarius_types::limits::{
    IMAP_ADDRESSES_READ_BYTES, IMAP_DESCRIPTION_MAX_BYTES, IMAP_NESTED_ADDRESSES_MAX_BYTES,
    IMAP_PART_HEADER_MAX_BYTES, IMAP_SESSIONS_PER_ACCOUNT_MAX, MIME_DEPTH_MAX, MIME_PARTS_MAX,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A message with a part of each kind.
const MAIL: &str = "From: \"Ann \\\"A\\\" One\" <ann@example.org>\r\n\
To: team: bob@example.org, Carl <carl@example.org>;, dan@example.org\r\n\
Subject: =?utf-8?q?caf=C3=A9?= at\r\n eight\r\n\
Date: Sun, 6 Dec 2026 09:08:07 +0530\r\n\
Message-ID: <one@example.org>\r\n\
In-Reply-To: <zero@example.org>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b1\"\r\n\
\r\n\
Not shown.\r\n\
--b1\r\n\
Content-Type: text/plain; charset=utf-8; format=flowed\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
Content-Language: en, fr\r\n\
\r\n\
Caf=C3=A9 =\r\nau lait\r\n\
--b1\r\n\
Content-Type: message/rfc822\r\n\
Content-Description: forwarded\r\n\
\r\n\
From: eve@example.org\r\n\
Subject: inner\r\n\
Content-Type: multipart/alternative; boundary=b2\r\n\
\r\n\
--b2\r\n\
\r\n\
plain\r\n\
--b2\r\n\
Content-Type: text/html\r\n\
\r\n\
<p>html</p>\r\n\
--b2--\r\n\
\r\n\
--b1\r\n\
Content-Type: application/octet-stream; name=\"a.bin\"\r\n\
Content-Disposition: attachment; filename=\"a.bin\"\r\n\
Content-Transfer-Encoding: base64\r\n\
Content-ID: <file@example.org>\r\n\
\r\n\
AAEC\r\nAw==\r\n\
--b1--\r\n";

/// What stands in `MAIL` from `start` up to `end`.
fn between(start: &str, end: &str) -> &'static str {
    let from = MAIL.find(start).expect("there");
    let to = from + MAIL[from..].find(end).expect("there");
    &MAIL[from..to]
}

fn literal(text: &str) -> String {
    format!("{{{}}}\r\n{text}", text.len())
}

/// A site whose Inbox has [`MAIL`], and a client that selected it.
async fn with_mail(lacks_parts: bool) -> (Site, Client) {
    let site = Site::open().await;
    let edit = |details: &mut tabellarius_store::MessageDetails| {
        if lacks_parts {
            details.parts.truncate(1);
            details.partial.push(Partial::Row);
        }
    };
    let inbox = "INBOX";
    site.mail
        .deliver(user(), inbox, MAIL.as_bytes(), edit)
        .await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    (site, client)
}

#[tokio::test]
async fn a_message_is_described_as_it_is_with_or_without_its_parts_in_its_row() {
    for lacks_parts in [false, true] {
        let (site, mut client) = with_mail(lacks_parts).await;
        let size = MAIL.len();
        assert_eq!(
            client
                .hear("FETCH 1 (UID FLAGS INTERNALDATE RFC822.SIZE)")
                .await,
            [format!(
                "* 1 FETCH (UID 1 FLAGS () INTERNALDATE \"06-Dec-2026 00:00:00 +0000\" \
                 RFC822.SIZE {size})"
            )]
        );
        // From the row, or as it is written when the row lacks something.
        let (date, subject) = if lacks_parts {
            ("Sun, 6 Dec", "=?utf-8?q?caf=C3=A9?= at eight")
        } else {
            ("Sun, 06 Dec", "=?UTF-8?B?Y2Fmw6kgYXQgZWlnaHQ=?=")
        };
        assert_eq!(
            client.hear("FETCH 1 ENVELOPE").await,
            [format!(
                "* 1 FETCH (ENVELOPE (\"{date} 2026 09:08:07 +0530\" \
                 \"{subject}\" \
                 ((\"Ann \\\"A\\\" One\" NIL \"ann\" \"example.org\")) \
                 ((\"Ann \\\"A\\\" One\" NIL \"ann\" \"example.org\")) \
                 ((\"Ann \\\"A\\\" One\" NIL \"ann\" \"example.org\")) \
                 ((NIL NIL \"team\" NIL)(NIL NIL \"bob\" \"example.org\")\
                 (\"Carl\" NIL \"carl\" \"example.org\")(NIL NIL NIL NIL)\
                 (NIL NIL \"dan\" \"example.org\")) NIL NIL \
                 \"<zero@example.org>\" \"<one@example.org>\"))"
            )]
        );
        let inner = between("From: eve", "\r\n--b1\r\nContent-Type: app").len();
        let lines = between("From: eve", "\r\n--b1\r\nContent-Type: app")
            .matches('\n')
            .count();
        let text = between("Caf=", "\r\n--b1\r\nContent-Type: mess").len();
        let body = |is_extended: bool| {
            let only = |text: &'static str| if is_extended { text } else { "" };
            format!(
                "((\"text\" \"plain\" (\"charset\" \"utf-8\" \"format\" \"flowed\") NIL NIL \
                 \"quoted-printable\" {text} 1{})\
                 (\"message\" \"rfc822\" NIL NIL \"forwarded\" \"7bit\" {inner} \
                 (NIL \"inner\" ((NIL NIL \"eve\" \"example.org\")) \
                 ((NIL NIL \"eve\" \"example.org\")) ((NIL NIL \"eve\" \"example.org\")) \
                 NIL NIL NIL NIL NIL) \
                 ((\"text\" \"plain\" NIL NIL NIL \"7bit\" 5 0{})\
                 (\"text\" \"html\" NIL NIL NIL \"7bit\" 11 0{}) \"alternative\"{}) {lines}{})\
                 (\"application\" \"octet-stream\" (\"name\" \"a.bin\") \"<file@example.org>\" \
                 NIL \"base64\" 10{}) \"mixed\"{})",
                only(" NIL NIL (\"en\" \"fr\") NIL"),
                only(" NIL NIL NIL NIL"),
                only(" NIL NIL NIL NIL"),
                only(" (\"boundary\" \"b2\") NIL NIL NIL"),
                only(" NIL NIL NIL NIL"),
                only(" NIL (\"attachment\" (\"filename\" \"a.bin\")) NIL NIL"),
                only(" (\"boundary\" \"b1\") NIL NIL NIL"),
            )
        };
        assert_eq!(
            client.hear("FETCH 1 BODY").await,
            [format!("* 1 FETCH (BODY {})", body(false))]
        );
        assert_eq!(
            client.hear("FETCH 1 (BODYSTRUCTURE)").await,
            [format!("* 1 FETCH (BODYSTRUCTURE {})", body(true))]
        );
        assert_eq!(site.events(), []);
    }
}

/// Whoever answers all of them writes to nobody less than the sender did.
#[tokio::test]
async fn every_recipient_is_told_whatever_the_row_has_room_for() {
    let list = |names: std::ops::Range<usize>| {
        let one = |n| format!("\"Doe, {n:03}\" <person{n:03}@example.org>");
        names.map(one).collect::<Vec<_>>().join(",\r\n ")
    };
    // Longer than the chunks of a blob, of which the last one is damaged.
    let mail = format!(
        "From: ann@example.org\r\nTo: nobody@example.org\r\nTo: {}\r\nCc: {}\r\n\r\n{}",
        list(0..400),
        list(400..420),
        "a line\r\n".repeat(50_000)
    );
    let site = Site::open().await;
    site.mail
        .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
        .await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let with_structure = client.hear("FETCH 1 (ENVELOPE BODYSTRUCTURE)").await;

    let [blob] = &site.mail.blobs(user())[..] else {
        panic!("one message");
    };
    let mut bytes = std::fs::read(blob).expect("there");
    *bytes.last_mut().expect("not empty") ^= 1;
    std::fs::write(blob, bytes).expect("damaged");
    let answer = client.ask("FETCH 1 BODYSTRUCTURE").await;
    assert!(answer.starts_with("NO [CORRUPTION]"), "{answer}");

    let told = client.hear("FETCH 1 ENVELOPE").await;
    let told = told[0].strip_suffix("))").expect("an envelope");
    let of = |numbers: std::ops::Range<usize>| {
        let one = |n| format!("(\"Doe, {n:03}\" NIL \"person{n:03}\" \"example.org\")");
        numbers.map(one).collect::<String>()
    };
    let lists = format!(" ({}) ({}) NIL NIL NIL", of(0..400), of(400..420));
    assert!(told.ends_with(&lists), "{told}");
    assert!(with_structure[0].starts_with(&format!("{told}) BODYSTRUCTURE (")));
}

/// What is not told of a list is an address, never the end of one.
#[tokio::test]
async fn a_list_past_what_is_read_ends_with_a_whole_address() {
    let list = |least: usize| {
        let mut list = String::new();
        for n in 0..100_000 {
            if list.len() > least {
                break;
            }
            list.push_str(&format!("person{n:05}@example.org, "));
        }
        list
    };
    let site = Site::open().await;
    for (least, wraps) in [
        (IMAP_DESCRIPTION_MAX_BYTES as usize, false),
        (2 * IMAP_NESTED_ADDRESSES_MAX_BYTES, true),
        // Past what is read of the header too.
        (2 * IMAP_PART_HEADER_MAX_BYTES, true),
    ] {
        let mut mail = format!("From: ann@example.org\r\nTo: {}\r\n\r\nx", list(least));
        if wraps {
            mail.insert_str(0, "Subject: out\r\nContent-Type: message/rfc822\r\n\r\n");
        }
        site.mail
            .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
            .await;
    }
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let raw = "person00000@example.org, ".len();
    let told = "(NIL NIL \"person00000\" \"example.org\")".len();
    let nested = (IMAP_NESTED_ADDRESSES_MAX_BYTES - 1) / raw;
    let longest = IMAP_DESCRIPTION_MAX_BYTES as usize / told;
    assert!(
        longest * raw > 10 * IMAP_ADDRESSES_READ_BYTES,
        "in many pieces"
    );
    for (number, item, expected) in [
        (1, "ENVELOPE", longest - 20..longest),
        (2, "BODY", nested..nested + 1),
        (3, "BODY", nested..nested + 1),
    ] {
        let told = client.hear(&format!("FETCH {number} {item}")).await;
        let named: Vec<_> = told[0].split("NIL \"person").skip(1).collect();
        for (place, address) in named.iter().enumerate() {
            let whole = format!("{place:05}\" \"example.org\")");
            assert!(address.starts_with(&whole), "{place}: {address}");
        }
        assert!(expected.contains(&named.len()), "{number}: {}", named.len());
    }
}

#[tokio::test]
async fn an_envelope_says_what_the_header_does_when_nobody_can_read_it() {
    let site = Site::open().await;
    for mail in [
        "Subject:\r\nTo: root, Ann <ann>\r\n\r\nx",
        "Date: tomorrow\r\nIn-Reply-To: your letter\r\nTo: a@example.org\r\nSubject: s\r\n\r\nx",
        "To: a@example.org\r\n\r\nx",
    ] {
        site.mail
            .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
            .await;
    }
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let to = "((NIL NIL \"a\" \"example.org\"))";
    assert_eq!(
        client.hear("FETCH 1:3 ENVELOPE").await,
        [
            // RFC 3501 (section 7.4.2): the mailbox is the third field.
            "* 1 FETCH (ENVELOPE (NIL \"\" NIL NIL NIL \
             ((NIL NIL \"root\" \"\")(NIL NIL \"Ann\" \"\")) NIL NIL NIL NIL))"
                .to_owned(),
            format!(
                "* 2 FETCH (ENVELOPE (\"tomorrow\" \"s\" NIL NIL NIL {to} NIL NIL \
                 \"your letter\" NIL))"
            ),
            format!("* 3 FETCH (ENVELOPE (NIL NIL NIL NIL NIL {to} NIL NIL NIL NIL))"),
        ]
    );
}

#[tokio::test]
async fn a_multipart_without_parts_is_a_text() {
    let site = Site::open().await;
    for boundary in ["", "; boundary=b"] {
        let mail = format!("Content-Type: multipart/mixed{boundary}\r\n\r\none\r\ntwo\r\n");
        site.mail
            .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
            .await;
    }
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    assert_eq!(
        client.hear("FETCH 1:2 BODY").await,
        [
            "* 1 FETCH (BODY (\"text\" \"plain\" NIL NIL NIL \"7bit\" 10 2))",
            "* 2 FETCH (BODY (\"text\" \"plain\" (\"boundary\" \"b\") NIL NIL \"7bit\" 10 2))",
        ]
    );
}

#[tokio::test]
async fn the_size_of_a_part_that_is_not_there_is_left_out() {
    let (_site, mut client) = with_mail(false).await;
    for (items, expected) in [
        ("BINARY.SIZE[9]", None),
        ("(BINARY.SIZE[8] BINARY.SIZE[9])", None),
        ("(BINARY.SIZE[9] UID)", Some("UID 1")),
        (
            "(BINARY.SIZE[9] BINARY.SIZE[3] BINARY.SIZE[8] BODY.PEEK[9])",
            Some("BINARY.SIZE[3] 4 BODY[9] NIL"),
        ),
    ] {
        let expected = expected.map(|items| format!("* 1 FETCH ({items})"));
        assert_eq!(
            client.hear(&format!("FETCH 1 {items}")).await,
            Vec::from_iter(expected),
            "{items}"
        );
    }
}

/// A client may have sent the next command, which names messages by the
/// numbers it knows.
#[tokio::test]
async fn no_number_moves_under_a_command_that_is_refused() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[][..]; 20]).await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let sections: Vec<_> = (1..40).map(|n| format!("BODY.PEEK[{n}]")).collect();
    let too_much = format!("FETCH 1 ({})", sections.join(" "));
    for (uid, (command, tells)) in (1..).zip([
        (&*too_much, false),
        ("FETCH 99 UID", false),
        ("fetch 5 (NOPE)", false),
        ("FETCH", false),
        // Neither is served yet, and a client may send them all the same.
        ("STORE 1 NOPE", false),
        ("SEARCH NOPE", false),
        // These have no number of a message.
        ("UID FETCH 5 (NOPE)", true),
        ("STATUS", true),
    ]) {
        let remove = MailboxOp::remove_messages(inbox, vec![uid]);
        site.mail.act(user(), [remove]).await;
        let gone = ["* 1 EXPUNGE"];
        let (told, answer) = client.say(command).await;
        assert!(!answer.starts_with("OK"), "{command}: {answer}");
        assert_eq!(told, gone[..usize::from(tells)], "{command}");
        let told = client.hear("NOOP").await;
        assert_eq!(told, gone[usize::from(tells)..], "{command}");
    }
}

#[tokio::test]
async fn every_section_gives_the_bytes_it_names() {
    for lacks_parts in [false, true] {
        let (site, mut client) = with_mail(lacks_parts).await;
        let header = between("From: ", "Not shown.");
        let inner = between("From: eve", "\r\n--b1\r\nContent-Type: app");
        let inner_header = between("From: eve", "--b2\r\n\r\nplain");
        for (section, expected) in [
            ("", MAIL),
            ("HEADER", header),
            ("TEXT", &MAIL[header.len()..]),
            ("1", between("Caf=", "\r\n--b1\r\nContent-Type: mess")),
            ("1.MIME", between("Content-Type: text/plain; ch", "Caf=")),
            ("2", inner),
            ("2.HEADER", inner_header),
            ("2.TEXT", &inner[inner_header.len()..]),
            ("2.1", "plain"),
            ("2.1.MIME", "\r\n"),
            ("2.2", "<p>html</p>"),
            ("3", "AAEC\r\nAw=="),
            ("HEADER.FIELDS (date \"FROM\")", ""),
            ("2.HEADER.FIELDS (Subject X-None)", "Subject: inner\r\n\r\n"),
            ("HEADER.FIELDS (X-None)", "\r\n"),
        ] {
            let expected = if section.starts_with("HEADER.FIELDS (date") {
                let date = "Date: Sun, 6 Dec 2026 09:08:07 +0530\r\n\r\n";
                format!("{}{date}", between("From: \"Ann", "To: team"))
            } else {
                expected.to_owned()
            };
            let label = section.replace("\"FROM\"", "FROM");
            assert_eq!(
                client.hear(&format!("FETCH 1 BODY.PEEK[{section}]")).await,
                [format!("* 1 FETCH (BODY[{label}] {})", literal(&expected))],
                "{section}"
            );
            // Any piece of it, past its end too.
            for (origin, count) in [(0, 3), (2, 5), (1, 100_000), (99_999, 1)] {
                let asked = format!("FETCH 1 BODY.PEEK[{section}]<{origin}.{count}>");
                let end = (origin + count).min(expected.len());
                let piece = expected.get(origin..end).unwrap_or_default();
                assert_eq!(
                    client.hear(&asked).await,
                    [format!(
                        "* 1 FETCH (BODY[{label}]<{origin}> {})",
                        literal(piece)
                    )],
                    "{asked}"
                );
            }
        }
        for section in ["4", "1.1", "2.3", "3.HEADER", "1.TEXT"] {
            assert_eq!(
                client.hear(&format!("FETCH 1 BODY.PEEK[{section}]")).await,
                [format!("* 1 FETCH (BODY[{section}] NIL)")]
            );
        }
        let not = client
            .hear("FETCH 1 BODY.PEEK[2.HEADER.FIELDS.NOT (SUBJECT)]")
            .await;
        let kept = inner_header.replace("Subject: inner\r\n", "");
        let label = "BODY[2.HEADER.FIELDS.NOT (SUBJECT)]";
        assert_eq!(not, [format!("* 1 FETCH ({label} {})", literal(&kept))]);

        let decoded = "Caf\u{e9} au lait";
        assert_eq!(
            client
                .hear("FETCH 1 (BINARY.SIZE[1] BINARY.PEEK[1] BINARY.PEEK[3]<1.2>)")
                .await,
            [format!(
                "* 1 FETCH (BINARY.SIZE[1] {} BINARY[1] ~{} BINARY[3]<1> ~{{2}}\r\n\u{1}\u{2})",
                decoded.len(),
                literal(decoded)
            )]
        );
        assert_eq!(site.events(), []);
    }
}

#[tokio::test]
async fn reading_a_message_marks_it_where_it_may_be_and_says_so() {
    let (_site, mut client) = with_mail(false).await;
    for peek in [
        "BODY.PEEK[]",
        "RFC822.HEADER",
        "BINARY.PEEK[1]",
        "BINARY.SIZE[1]",
        "BODY",
    ] {
        client.hear(&format!("FETCH 1 {peek}")).await;
    }
    client.hear("EXAMINE INBOX").await;
    client.hear("FETCH 1 BODY[]").await;
    assert_eq!(client.hear("FETCH 1 FLAGS").await, ["* 1 FETCH (FLAGS ())"]);
    client.hear("SELECT INBOX").await;
    assert_eq!(
        client.hear("FETCH 1 BODY[2.1]").await,
        [
            "* 1 FETCH (BODY[2.1] {5}\r\nplain)",
            "* 1 FETCH (UID 1 FLAGS (\\Seen))"
        ]
    );
    // Once is enough.
    assert_eq!(
        client.hear("UID FETCH 1 (BODY[2.1])").await,
        ["* 1 FETCH (UID 1 BODY[2.1] {5}\r\nplain)"]
    );
}

#[tokio::test]
async fn the_messages_named_are_given_and_no_other() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[][..]; 5]).await;
    let mut client = site.client().await;
    let answer = client.ask("FETCH 1 FLAGS").await;
    assert_eq!(answer, "BAD No Mailbox is selected");
    client.hear("SELECT INBOX").await;
    let mut other = site.client().await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let remove = |uids| MailboxOp::remove_messages(inbox, uids);
    site.mail.act(user(), [remove(vec![2])]).await;
    client.hear("NOOP").await;
    other.hear("SELECT INBOX").await;

    let uid = |number: u32, uid: u32| format!("* {number} FETCH (UID {uid})");
    let all = [uid(1, 1), uid(2, 3), uid(3, 4), uid(4, 5)];
    assert_eq!(client.hear("FETCH 1:* UID").await, all);
    assert_eq!(
        client.hear("FETCH 4,2:1,2 UID").await,
        [&all[..2], &all[3..]].concat()
    );
    assert_eq!(client.hear("UID FETCH 2,4:9,77 UID").await, all[2..]);
    // The last one, whatever the number.
    assert_eq!(client.hear("UID FETCH 99:* UID").await, all[3..]);
    for past in ["5", "1:5", "2,9:*"] {
        let answer = client.ask(&format!("FETCH {past} UID")).await;
        assert_eq!(answer, "BAD There is no such message", "{past}");
    }

    // One leaves before the client knows of it.
    site.mail.act(user(), [remove(vec![3])]).await;
    for items in ["UID", "(UID BODY.PEEK[])"] {
        let (told, answer) = client.say(&format!("FETCH 1:3 {items}")).await;
        assert_eq!(
            answer,
            "NO [EXPUNGEISSUED] Some of the messages have been deleted"
        );
        let numbers: Vec<_> = told.iter().map(|line| &line[..9]).collect();
        assert_eq!(numbers, ["* 1 FETCH", "* 3 FETCH"], "{told:?}");
    }
    // Neither the answer nor what follows it moves a number.
    assert_eq!(
        other.hear("UID FETCH 3:4 UID").await,
        [uid(3, 4), "* 2 EXPUNGE".to_owned()]
    );
    assert_eq!(client.hear("NOOP").await, ["* 2 EXPUNGE"]);
    assert_eq!(
        client.hear("FETCH 1:* UID").await,
        [uid(1, 1), uid(2, 4), uid(3, 5)]
    );

    site.mail.act(user(), [remove(vec![1, 4, 5])]).await;
    client.hear("NOOP").await;
    let answer = client.ask("FETCH 1:* UID").await;
    assert_eq!(answer, "BAD There is no such message");
    assert_eq!(client.hear("UID FETCH 1:* UID").await, [""; 0]);
}

#[tokio::test]
async fn flags_are_told_with_the_keywords_the_client_may_not_know() {
    let site = Site::open().await;
    site.mail
        .append(user(), "INBOX", &[&["$seen", "work"], &[]])
        .await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let told = client.hear("FETCH 1:2 FAST").await;
    let is_new = |line: &&String| line.starts_with("* FLAGS (") && line.contains(" work");
    assert_eq!(told.iter().filter(is_new).count(), 1, "{told:?}");
    let ends: Vec<_> = told[2..].iter().map(|line| &line[..28]).collect();
    assert!(
        ends[0].starts_with("* 1 FETCH (FLAGS (\\Seen work"),
        "{told:?}"
    );
    assert!(
        ends[1].starts_with("* 2 FETCH (FLAGS () INTERNAL"),
        "{told:?}"
    );
}

#[tokio::test]
async fn a_message_that_cannot_be_read_costs_no_other_one() {
    let site = Site::open().await;
    for text in ["one", "two", "three"] {
        let mail = format!("Subject: {text}\r\n\r\n{text}\r\n");
        site.mail
            .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
            .await;
    }
    let unknown = "Content-Type: a/b\r\nContent-Transfer-Encoding: x-odd\r\n\r\nodd";
    site.mail
        .deliver(user(), "INBOX", unknown.as_bytes(), |_| {})
        .await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let (told, answer) = client.say("FETCH 1:* BINARY.PEEK[1]").await;
    assert_eq!(told.len(), 3);
    assert_eq!(
        answer,
        "NO [UNKNOWN-CTE] The encoding of some of the parts is not known"
    );

    let blobs = site.mail.blobs(user());
    assert_eq!(blobs.len(), 4, "{blobs:?}");
    std::fs::remove_file(&blobs[0]).expect("removed");
    let mut damaged = std::fs::read(&blobs[1]).expect("read");
    *damaged.last_mut().expect("bytes") ^= 1;
    std::fs::write(&blobs[1], damaged).expect("written");
    let (lines, _guard) = logs::Lines::capture();
    // A client that asks again does not fill the journal: one
    // message that is lost is told for all, and each is counted.
    for expected in [1, 0] {
        let (told, answer) = client.say("FETCH 1:* BODY.PEEK[]").await;
        assert_eq!(told.len(), 2, "{told:?}");
        assert_eq!(
            answer,
            "NO [CORRUPTION] Some of the messages cannot be read"
        );
        assert_eq!(site.events(), [Event::MessageLost; 2]);
        let logged = lines.take();
        let count = logged.matches("a message cannot be read").count();
        assert_eq!(count, expected, "{logged}");
    }
    // What the rows say does not need them.
    assert_eq!(client.hear("FETCH 1:* (FLAGS RFC822.SIZE)").await.len(), 4);
}

#[tokio::test]
async fn the_quota_is_told_with_its_limit_if_there_is_one() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[][..]; 200]).await;
    let mut client = site.client().await;
    let none = "NO [NONEXISTENT] There is no such quota root";
    assert_eq!(client.ask("GETQUOTA \"\"").await, none);
    assert_eq!(
        client.hear("GETQUOTAROOT inbox").await,
        ["* QUOTAROOT INBOX"]
    );
    *site.stage.site.quota.lock().unwrap() = Some(10 * 1_024);
    let quota = "* QUOTA \"\" (STORAGE 2 10)";
    assert_eq!(client.hear("GETQUOTA \"\"").await, [quota]);
    assert_eq!(
        client.hear("GETQUOTAROOT inbox").await,
        ["* QUOTAROOT INBOX \"\"", quota]
    );
    let answer = client.ask("GETQUOTA other").await;
    assert_eq!(answer, none);
    let answer = client.ask("GETQUOTAROOT other").await;
    assert_eq!(answer, "NO [NONEXISTENT] There is no such Mailbox");
    let answer = client.ask("SETQUOTA \"\" (STORAGE 512)").await;
    assert_eq!(answer, "NO [NOPERM] The administrator sets the quotas");
}

/// A message of more than a client that does not read leaves room for.
fn long_mail() -> String {
    format!("Subject: long\r\n\r\n{}", "0123456789\r\n".repeat(20_000))
}

/// Has a client ask for the long message, and read its first byte.
async fn stall(site: &Site) -> Client {
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let sent = b"t FETCH 1:2 (UID BODY.PEEK[])\r\n";
    client.stream.write_all(sent).await.expect("sent");
    let first = client.stream.read_u8().await.expect("it began");
    client.unread.push(first);
    client
}

#[tokio::test]
async fn a_client_that_reads_slowly_keeps_nobody_from_the_mail() {
    let site = Site::open().await;
    let mail = long_mail();
    for _ in 0..2 {
        site.mail
            .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
            .await;
    }
    let mut stalled = Vec::new();
    // Many more than there is room to read at once.
    for _ in 0..IMAP_SESSIONS_PER_ACCOUNT_MAX - 1 {
        stalled.push(stall(&site).await);
    }
    let mut other = site.client().await;
    other.hear("SELECT INBOX").await;
    let whole = |number: u32| format!("* {number} FETCH (UID {number} BODY[] {})", literal(&mail));
    assert_eq!(
        other.hear("FETCH 1:2 (UID BODY.PEEK[])").await,
        [whole(1), whole(2)]
    );
    for client in &mut stalled {
        for number in [1, 2] {
            assert_eq!(client.response().await, whole(number));
        }
        assert_eq!(client.response().await, "t OK Done");
    }
}

/// Whatever ends a session, a client never takes the reason for the rest of a
/// message.
#[tokio::test]
async fn nothing_is_said_in_the_middle_of_a_message() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        Stop,
        Cut,
        SignedOut,
        Lost,
    }
    for end in [End::Stop, End::Cut, End::SignedOut, End::Lost] {
        let site = Site::open().await;
        let mail = long_mail();
        for _ in 0..2 {
            site.mail
                .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
                .await;
        }
        let mut client = stall(&site).await;
        match end {
            End::Stop => site.stage.goodbye.cancel(),
            End::Cut => {
                site.stage.goodbye.cancel();
                site.stage.cut.cancel();
            }
            End::SignedOut => site.stage.accounts.grants.lock().unwrap()[0].cancel(),
            End::Lost => {
                for blob in site.mail.blobs(user()) {
                    std::fs::remove_file(blob).expect("removed");
                }
            }
        }
        let mut heard = std::mem::take(&mut client.unread);
        client.stream.read_to_end(&mut heard).await.expect("read");
        client.session.await.expect("no panic");
        let heard = String::from_utf8(heard).expect("text");
        let whole = format!("* 1 FETCH (UID 1 BODY[] {})\r\n", literal(&mail));
        if end == End::Stop {
            // What was under way is given whole, and nothing more starts.
            let after = heard.strip_prefix(&whole).expect("the first one");
            assert!(after.ends_with("* BYE The server is stopping\r\n"));
        } else {
            assert!(
                whole.starts_with(&heard) && heard.len() < whole.len(),
                "{end:?}"
            );
        }
        let expected = match end {
            End::Stop | End::Cut => None,
            End::SignedOut => Some(Event::SignedOut),
            End::Lost => Some(Event::MessageLost),
        };
        assert_eq!(site.events(), Vec::from_iter(expected), "{end:?}");
    }
}

#[tokio::test]
async fn a_command_that_asks_for_too_much_is_refused() {
    let (_site, mut client) = with_mail(false).await;
    let sections: Vec<_> = (1..40).map(|n| format!("BODY.PEEK[{n}]")).collect();
    let answer = client
        .ask(&format!("FETCH 1 ({})", sections.join(" ")))
        .await;
    assert_eq!(answer, "NO [LIMIT] The command asks for too much at once");
    for command in ["FETCH 1", "FETCH 0 FLAGS", "UID FETCH 1 ()", "UID NEVER 1"] {
        let answer = client.ask(command).await;
        assert_eq!(answer, "BAD Invalid arguments", "{command}");
    }
}

/// What a message says of itself goes out as text, whatever it holds.
#[tokio::test]
async fn no_byte_of_a_message_ends_a_line() {
    let hostile = "From: \"a\r\n b\" <x@example.org>\r\n\
        Subject: =?utf-8?q?one=0D=0A*_1_FETCH_=28FLAGS_=28=29=29?=\r\n\
        Message-ID: <\"a)(b\"@example.org>\r\n\
        Content-Type: text/plain; name=\"q\\\"\\\\ \u{e9}\"; x=\"{3}\"\r\n\
        Content-Description: \u{1}{5}\r\n\
        Content-Location: a\r\n b\0\r\n\r\nx";
    let site = Site::open().await;
    site.mail
        .deliver(user(), "INBOX", hostile.as_bytes(), |_| {})
        .await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    // The codec reads each answer, or the client fails.
    for items in [
        "ENVELOPE",
        "BODYSTRUCTURE",
        "FULL",
        "(ENVELOPE BODY[HEADER])",
    ] {
        let told = client.hear(&format!("FETCH 1 {items}")).await;
        assert!(told[0].starts_with("* 1 FETCH ("), "{told:?}");
    }
    let change = (FlagAction::Add, &["$flagged"][..], false);
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    site.mail.flag(user(), inbox, &[1], change).await;
    let expected = ["* 1 FETCH (UID 1 FLAGS (\\Flagged \\Seen))"];
    assert_eq!(client.hear("NOOP").await, expected, "of {USER}");
}

/// `depth` messages, each inside the one before.
fn nested(depth: usize) -> Vec<u8> {
    let header = "Subject: again\r\nContent-Type: message/rfc822\r\n\r\n";
    [header.repeat(depth), "the end".to_owned()].concat().into()
}

fn with_parts(count: usize) -> Vec<u8> {
    let part = "--b\r\nContent-Type: text/plain; name=\"a file\"\r\n\r\nx\r\n";
    let header = "Content-Type: multipart/mixed; boundary=b\r\n\r\n";
    format!("{header}{}--b--\r\n", part.repeat(count)).into()
}

/// Whatever a message holds and wherever its writes end, a client gets one
/// description, which it can read.
#[test]
fn a_description_is_the_same_whatever_the_writes_it_goes_out_in() {
    let long = "x".repeat(3_000);
    for mail in [
        MAIL.as_bytes().to_vec(),
        Vec::new(),
        b"no header".to_vec(),
        b"Content-Type: multipart/mixed; boundary=b\r\n\r\nnothing".to_vec(),
        b"To: a@example.org\r\nto: b@example.org,\r\n c@example.org\r\nDate: never".to_vec(),
        format!("To: {}\r\n\r\n", "a@example.org, ".repeat(3_000)).into(),
        b"Content-Type: message/rfc822\r\n\r\n".to_vec(),
        b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\nYTogYg0KDQpj"
            .to_vec(),
        format!("Subject: {long}\r\nTo: {long}@example.org, \"{long}\" <a@b>\r\n\r\n").into(),
        nested(MIME_DEPTH_MAX / 2),
        nested(2 * MIME_DEPTH_MAX),
        with_parts(20),
        with_parts(MIME_PARTS_MAX + 1),
    ] {
        let text = read_message(&mail);
        let whole = wire::description(&text, &mail, usize::MAX).expect("in memory");
        assert_describes(&whole);
        for write in [1, 7, 100, 8_192] {
            // Each write of a large one reads it again.
            if whole.len() / write < 5_000 {
                let cut = wire::description(&text, &mail, write).expect("in memory");
                assert!(cut == whole, "{write} at a time");
            }
        }
    }
}

/// Many chunks of a body may hold no byte of what it says: the jobs that read
/// them give nothing, and the ones after do.
#[tokio::test]
async fn a_long_stretch_that_says_nothing_is_no_end() {
    let site = Site::open().await;
    let (before, after) = ("x".repeat(9_000), "y".repeat(9_000));
    // Each is a line end that is not in the text.
    let nothing = "=\r\n".repeat(1_200_000);
    let header = "Content-Transfer-Encoding: quoted-printable\r\n\r\n";
    let mail = format!("{header}{before}{nothing}{after}");
    site.mail
        .deliver(user(), "INBOX", mail.as_bytes(), |_| {})
        .await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    let told = client
        .hear("FETCH 1 (BINARY.SIZE[1] BINARY.PEEK[1] BINARY.PEEK[1]<7.17990>)")
        .await;
    let text = format!("{before}{after}");
    let expected = format!(
        "* 1 FETCH (BINARY.SIZE[1] 18000 BINARY[1] ~{{18000}}\r\n{text} \
         BINARY[1]<7> ~{{17990}}\r\n{})",
        &text[7..17_997]
    );
    assert!(told == [expected], "{}", told[0].len());
}
