//! What a session answers, whatever the reads its commands come in.

#![forbid(unsafe_code)]

#[path = "../../smtp/tests/logs/mod.rs"]
mod logs;
mod mail_store;
mod support;

use std::sync::atomic::Ordering;

use imap_types::utils::indicators::is_atom_char;
use mail_store::{MailStore, account};
use support::{
    HAS_NO_PSEUDONYM, Heard, LIMITED, Over, PANICS, PASSWORD, SIGNED_IN, Stage, TAKEN_BACK,
    UNKNOWN_FOR_NOW, assert_same,
};
use tabellarius_imap::{Capability, Event};
use tabellarius_types::limits::{
    ACTOR_TEXT_MAX_BYTES, IMAP_BAD_COMMANDS_MAX, IMAP_COMMAND_MAX_BYTES, IMAP_FAILED_SIGN_INS_MAX,
    IMAP_ID_FIELDS_MAX, IMAP_SESSIONS_PER_ACCOUNT_MAX, IMAP_STRANGER_COMMAND_MAX_BYTES,
    IMAP_TAG_MAX_BYTES,
};

const IN_PLAINTEXT: &str = "CAPABILITY IMAP4rev1 IMAP4rev2 LITERAL+ ID STARTTLS LOGINDISABLED";
const OVER_TLS: &str = "CAPABILITY IMAP4rev1 IMAP4rev2 LITERAL+ ID SASL-IR AUTH=PLAIN";
/// `\0` 7 `\0` and the password.
const PLAIN_OF_7: &str = "ADcAY29ycmVjdCBob3JzZQ==";

/// What the server says to `sent` after its greeting, cut at every byte and
/// byte by byte, and what it gathered.
async fn say(over: Over, sent: &[u8]) -> Heard {
    let bytes: Vec<_> = sent.chunks(1).collect();
    let mut heard = assert_same(over, sent, &bytes).await;
    for at in 1..sent.len().min(400) {
        let (first, second) = sent.split_at(at);
        assert_same(over, sent, &[first, second]).await;
    }
    let capabilities = match over {
        Over::Plaintext => IN_PLAINTEXT,
        Over::Tls => OVER_TLS,
    };
    let greeting = heard.lines.remove(0);
    assert_eq!(
        greeting,
        format!("* OK [{capabilities}] Tabellarius is ready")
    );
    heard
}

/// The answers to `sent` alone, after a sign-in, and the events.
async fn say_signed_in(sent: &[u8]) -> Heard {
    let sign_in = format!("s AUTHENTICATE PLAIN {PLAIN_OF_7}\r\n");
    let mut heard = say(Over::Tls, &[sign_in.as_bytes(), sent].concat()).await;
    let answer = heard.lines.remove(0);
    assert_eq!(answer, format!("s OK [{SIGNED_IN}] Signed in"));
    heard
}

fn asked(username: &str, password: &str) -> Vec<(String, String)> {
    vec![(username.to_owned(), password.to_owned())]
}

#[tokio::test]
async fn a_peer_signs_in_by_either_command_in_every_form() {
    let signed_in = format!("a OK [{SIGNED_IN}] Signed in");
    for (sent, continuations) in [
        (format!("a LOGIN 7 \"{PASSWORD}\"\r\n"), vec![]),
        (format!("a login \"7\" {{13+}}\r\n{PASSWORD}\r\n"), vec![]),
        (
            format!("a LOGIN {{1}}\r\n7 {{13}}\r\n{PASSWORD}\r\n"),
            vec!["+ Go on"; 2],
        ),
        (format!("a AUTHENTICATE PLAIN {PLAIN_OF_7}\r\n"), vec![]),
        (
            format!("a authenticate plain\r\n{PLAIN_OF_7}\r\n"),
            vec!["+ "],
        ),
        // It acts for itself.
        (
            "a AUTHENTICATE PLAIN NwA3AGNvcnJlY3QgaG9yc2U=\r\n".to_owned(),
            vec![],
        ),
    ] {
        let heard = say(Over::Tls, sent.as_bytes()).await;
        let expected = [continuations, vec![signed_in.as_str()]].concat();
        assert_eq!(heard.lines, expected, "{sent}");
        assert_eq!(heard.asked, asked("7", PASSWORD), "{sent}");
        assert_eq!(heard.events, [], "{sent}");
    }
}

#[tokio::test]
async fn a_password_comes_as_it_was_written() {
    let caf = "caf\u{e9}\"\\";
    let quoted = "a LOGIN 7 \"caf\u{e9}\\\"\\\\\"\r\n".to_owned();
    let literal = format!("a LOGIN 7 {{{}+}}\r\n{caf}\r\n", caf.len());
    for (sent, password) in [
        (quoted, caf),
        (literal, caf),
        (
            "a LOGIN 7 {9+}\r\nx {3}\r\n\r\r\r\n".to_owned(),
            "x {3}\r\n\r\r",
        ),
        ("a LOGIN 7 \"\"\r\n".to_owned(), ""),
        ("a LOGIN 7 {0+}\r\n\r\n".to_owned(), ""),
        ("a LOGIN 7 ]x\r\n".to_owned(), "]x"),
    ] {
        let heard = say(Over::Tls, sent.as_bytes()).await;
        assert_eq!(heard.asked, asked("7", password), "{sent}");
    }
}

#[tokio::test]
async fn every_failure_to_sign_in_has_one_answer() {
    for sent in [
        "a LOGIN 7 wrong\r\n",
        "a LOGIN nobody \"correct horse\"\r\n",
        // For somebody else: `8`, by `7`.
        "a AUTHENTICATE PLAIN OAA3AGNvcnJlY3QgaG9yc2U=\r\n",
        // A user name that is no UTF-8.
        "a AUTHENTICATE PLAIN AP8AeA==\r\n",
    ] {
        let heard = say(Over::Tls, sent.as_bytes()).await;
        let expected = ["a NO [AUTHENTICATIONFAILED] Sign-in failed"];
        assert_eq!(heard.lines, expected, "{sent}");
        assert_eq!(heard.events, [Event::SignInRefused], "{sent}");
    }
}

/// It is a wrong password to who types it, and counts as one, not a mistake of
/// the client.
#[tokio::test]
async fn a_password_in_another_charset_is_a_wrong_one() {
    for sent in [
        &b"a LOGIN 7 \"caf\xe9\"\r\n"[..],
        b"a LOGIN 7 {4+}\r\ncaf\xe9\r\n",
    ] {
        let heard = say(Over::Tls, sent).await;
        let expected = ["a NO [AUTHENTICATIONFAILED] Sign-in failed"];
        assert_eq!(heard.lines, expected, "{}", sent.escape_ascii());
        assert_eq!(heard.events, [Event::SignInRefused]);
    }
}

#[tokio::test]
async fn a_malformed_sign_in_is_no_failed_one() {
    for (sent, answer) in [
        ("a LOGIN 7\r\n", "Invalid arguments"),
        ("a LOGIN 7 x y\r\n", "Invalid arguments"),
        ("a LOGIN 7 \"x\r\n", "Invalid arguments"),
        ("a LOGIN 7 \"\\x\"\r\n", "Invalid arguments"),
        ("a LOGIN 7 {1+}\r\n\0\r\n", "Invalid arguments"),
        ("a AUTHENTICATE\r\n", "Invalid arguments"),
        ("a AUTHENTICATE PLAIN \r\n", "Invalid arguments"),
        ("a AUTHENTICATE PLAIN =\r\n", "Invalid arguments"),
        // One NUL, then three.
        ("a AUTHENTICATE PLAIN AHg=\r\n", "Invalid arguments"),
        ("a AUTHENTICATE PLAIN AHgAeAA=\r\n", "Invalid arguments"),
    ] {
        let heard = say(Over::Tls, sent.as_bytes()).await;
        assert_eq!(heard.lines, [format!("a BAD {answer}")], "{sent}");
        assert_eq!((heard.asked, heard.events), (vec![], vec![]), "{sent}");
    }
    for (response, answer) in [
        ("*", "a BAD Cancelled"),
        ("", "a BAD Invalid response"),
        ("b NOOP", "a BAD Invalid response"),
        // A line of its own, whatever it ends with.
        ("{3}", "a BAD Invalid response"),
    ] {
        let sent = format!("a AUTHENTICATE PLAIN\r\n{response}\r\nb NOOP\r\n");
        let heard = say(Over::Tls, sent.as_bytes()).await;
        assert_eq!(heard.lines, ["+ ", answer, "b OK Done"], "{sent}");
        assert_eq!(heard.asked, []);
    }
    let heard = say(Over::Tls, b"a AUTHENTICATE CRAM-MD5\r\n").await;
    assert_eq!(heard.lines, ["a NO Unsupported mechanism"]);
}

#[tokio::test]
async fn no_credential_is_taken_nor_asked_for_in_plaintext() {
    for sent in [
        "a LOGIN 7 \"correct horse\"\r\n",
        "a LOGIN 7 {13+}\r\ncorrect horse\r\n",
        // Refused before the literal is sent.
        "a LOGIN {1}\r\n",
        "a LOGIN 7 {13}\r\n",
        "a LOGIN\r\n",
        "a AUTHENTICATE PLAIN\r\n",
        "a AUTHENTICATE {5}\r\n",
        "a AUTHENTICATE PLAIN ADcAY29ycmVjdCBob3JzZQ==\r\n",
        "a AUTHENTICATE CRAM-MD5\r\n",
    ] {
        let heard = say(Over::Plaintext, sent.as_bytes()).await;
        let expected = ["a NO [PRIVACYREQUIRED] Start TLS first"];
        assert_eq!(heard.lines, expected, "{sent}");
        assert_eq!((heard.asked, heard.events), (vec![], vec![]), "{sent}");
    }
}

#[tokio::test]
async fn the_connection_is_given_back_after_starttls_unless_bytes_follow() {
    let stage = Stage::default();
    let heard = stage
        .hear(Over::Plaintext, &[b"a NOOP\r\nb STARTTLS\r\n"], true)
        .await;
    assert_eq!(heard.lines[1..], ["a OK Done", "b OK Begin the handshake"]);
    assert!(heard.is_given_back);

    let sent = b"b STARTTLS\r\nc LOGIN 7 x\r\n";
    for reads in [vec![&sent[..]], sent.chunks(1).collect()] {
        let heard = stage.hear(Over::Plaintext, &reads, false).await;
        assert_eq!(heard.lines[1..], ["* BYE Nothing may follow STARTTLS"]);
        assert_eq!(heard.events, [Event::BytesBeforeTls]);
        assert!(!heard.is_given_back);
    }

    let heard = say(Over::Tls, b"a STARTTLS\r\n").await;
    assert_eq!(heard.lines, ["a BAD TLS is active already"]);
}

/// A server that offers what it does not serve, or the reverse, is found
/// here.
#[tokio::test(start_paused = true)]
async fn every_capability_listed_is_served_and_no_other() {
    let mail = MailStore::open(&[7]).await;
    let encoded = b"Content-Transfer-Encoding: base64\r\n\r\nYQ==";
    mail.deliver(account(7), "Archive", encoded, |_| {}).await;
    for (over, sign_in, listed) in [
        (Over::Plaintext, "", IN_PLAINTEXT),
        (Over::Tls, "", OVER_TLS),
        (Over::Tls, "s LOGIN 7 \"correct horse\"\r\n", SIGNED_IN),
    ] {
        for capability in Capability::ALL {
            let is_listed = listed.split(' ').any(|name| name == capability.name());
            let (sent, answer) = match capability {
                // One is told of it before it can enable it.
                Capability::Imap4Rev2 if !sign_in.is_empty() => {
                    ("a ENABLE IMAP4rev2", "* ENABLED IMAP4rev2".to_owned())
                }
                Capability::Imap4Rev1 | Capability::Imap4Rev2 => {
                    ("a CAPABILITY", format!("* {listed}"))
                }
                Capability::LiteralPlus => {
                    let served = "* ID (\"name\" \"Tabellarius\")".to_owned();
                    ("a ID ({1+}\r\nx NIL)", served)
                }
                Capability::Id => ("a ID NIL", "a OK Done".to_owned()),
                Capability::StartTls => ("a STARTTLS", "a OK Begin the handshake".to_owned()),
                Capability::LoginDisabled => (
                    "a LOGIN 7 x",
                    "a NO [PRIVACYREQUIRED] Start TLS first".to_owned(),
                ),
                Capability::SaslIr => (
                    "a AUTHENTICATE PLAIN AHgAeA==",
                    "a NO [AUTHENTICATIONFAILED] Sign-in failed".to_owned(),
                ),
                Capability::AuthPlain => ("a AUTHENTICATE PLAIN", "+ ".to_owned()),
                Capability::Enable => ("a ENABLE X", "* ENABLED".to_owned()),
                Capability::Idle => ("a IDLE", "+ Idling".to_owned()),
                Capability::CondStore => ("a ENABLE CONDSTORE", "* ENABLED CONDSTORE".to_owned()),
                Capability::QResync => (
                    "a ENABLE QRESYNC\r\nb SELECT INBOX (QRESYNC (1 1))",
                    "b OK [READ-WRITE] Selected".to_owned(),
                ),
                Capability::Namespace => (
                    "a NAMESPACE",
                    "* NAMESPACE ((\"\" \"/\")) NIL NIL".to_owned(),
                ),
                Capability::Unselect => ("b SELECT INBOX\r\na UNSELECT", "a OK Done".to_owned()),
                Capability::UidPlus => (
                    "b SELECT Archive\r\na UID EXPUNGE 1",
                    "a OK Done".to_owned(),
                ),
                Capability::Move => (
                    "b SELECT INBOX\r\na MOVE 1 Archive",
                    "a BAD There is no such message".to_owned(),
                ),
                Capability::Children => (
                    "a LIST \"\" INBOX",
                    "* LIST (\\HasNoChildren) \"/\" INBOX".to_owned(),
                ),
                Capability::ListExtended => (
                    "a LIST (SUBSCRIBED) \"\" (Sent INBOX) RETURN (CHILDREN)",
                    "* LIST (\\HasNoChildren \\Subscribed) \"/\" INBOX".to_owned(),
                ),
                Capability::ListStatus => (
                    "a LIST \"\" INBOX RETURN (STATUS (MESSAGES))",
                    "* STATUS INBOX (MESSAGES 0)".to_owned(),
                ),
                Capability::SpecialUse => (
                    "a LIST (SPECIAL-USE) \"\" *",
                    "* LIST (\\HasNoChildren \\Junk) \"/\" Junk".to_owned(),
                ),
                Capability::StatusSize => (
                    "a STATUS INBOX (SIZE)",
                    "* STATUS INBOX (SIZE 0)".to_owned(),
                ),
                Capability::Esearch => (
                    "b SELECT INBOX\r\na SEARCH RETURN (COUNT) ALL\r\nd LOGOUT",
                    "* ESEARCH (TAG \"a\") COUNT 0".to_owned(),
                ),
                Capability::SearchRes => (
                    "b SELECT Archive\r\nc SEARCH RETURN (SAVE) ALL\r\na FETCH $ UID\r\nd LOGOUT",
                    "* 1 FETCH (UID 1)".to_owned(),
                ),
                Capability::Sort => (
                    "b SELECT Archive\r\na SORT (SIZE) UTF-8 ALL\r\nd LOGOUT",
                    "* SORT 1".to_owned(),
                ),
                Capability::ThreadReferences => (
                    "b SELECT Archive\r\na THREAD REFERENCES UTF-8 ALL\r\nd LOGOUT",
                    "* THREAD (1)".to_owned(),
                ),
                Capability::Binary => (
                    "b SELECT Archive\r\na FETCH 1 BINARY.SIZE[1]",
                    "* 1 FETCH (BINARY.SIZE[1] 1)".to_owned(),
                ),
                Capability::Quota => ("a GETQUOTAROOT INBOX", "* QUOTAROOT INBOX \"\"".to_owned()),
                Capability::QuotaStorage => {
                    ("a GETQUOTA \"\"", "* QUOTA \"\" (STORAGE 1 5)".to_owned())
                }
                Capability::Utf8Accept => {
                    ("a ENABLE UTF8=ACCEPT", "* ENABLED UTF8=ACCEPT".to_owned())
                }
            };
            let sent = format!("{sign_in}{sent}\r\n");
            // What it does not end by itself ends with its time.
            let stage = Stage::over(mail.kept());
            *stage.site.quota.lock().unwrap() = Some(5 * 1_024);
            // A search has two seconds, and a clock that stands still jumps past
            // them while it waits for the store.
            let has_time = matches!(
                capability,
                Capability::Esearch
                    | Capability::SearchRes
                    | Capability::Sort
                    | Capability::ThreadReferences
            );
            if has_time {
                tokio::time::resume();
            }
            let heard = stage.hear(over, &[sent.as_bytes()], true).await;
            if has_time {
                tokio::time::pause();
            }
            let is_served = heard.lines.contains(&answer);
            assert_eq!(is_served, is_listed, "{capability:?}: {:?}", heard.lines);
        }
    }
}

#[tokio::test]
async fn the_commands_of_any_state_are_served_in_each() {
    let sent = b"a noop\r\nb Capability\r\nc LOGOUT\r\nd NOOP\r\n";
    let of = |listed: &str| {
        vec![
            "a OK Done".to_owned(),
            format!("* {listed}"),
            "b OK Listed".to_owned(),
            "* BYE Goodbye".to_owned(),
            "c OK Goodbye".to_owned(),
        ]
    };
    let heard = say(Over::Plaintext, sent).await;
    assert_eq!(heard.lines, of(IN_PLAINTEXT));
    assert_eq!(say(Over::Tls, sent).await.lines, of(OVER_TLS));
    assert_eq!(say_signed_in(sent).await.lines, of(SIGNED_IN));
}

#[tokio::test]
async fn id_is_answered_in_every_state_up_to_its_limit_of_fields() {
    let answered = ["* ID (\"name\" \"Tabellarius\")", "a OK Done"];
    let fields = |count: usize| {
        let fields: Vec<_> = (0..count).map(|at| format!("\"f{at}\" \"v\"")).collect();
        format!("a ID ({})\r\n", fields.join(" "))
    };
    for (sent, expected) in [
        ("a ID NIL\r\n".to_owned(), &answered[..]),
        ("a ID ()\r\n".to_owned(), &answered),
        (
            "a id (\"NAME\" NIL \"x\" {1+}\r\ny)\r\n".to_owned(),
            &answered,
        ),
        (fields(IMAP_ID_FIELDS_MAX), &answered),
        (fields(IMAP_ID_FIELDS_MAX + 1), &["a BAD Too many fields"]),
        ("a ID\r\n".to_owned(), &["a BAD Invalid arguments"]),
        (
            "a ID (\"name\")\r\n".to_owned(),
            &["a BAD Invalid arguments"],
        ),
    ] {
        let sent = sent.as_bytes();
        assert_eq!(say(Over::Plaintext, sent).await.lines, expected);
        assert_eq!(say(Over::Tls, sent).await.lines, expected);
        assert_eq!(say_signed_in(sent).await.lines, expected);
    }
}

#[tokio::test]
async fn enable_and_namespace_are_for_who_signed_in() {
    let sent = b"a ENABLE CONDSTORE X-UNKNOWN\r\nb NAMESPACE\r\nc ENABLE\r\n";
    let heard = say_signed_in(sent).await;
    let expected = [
        "* ENABLED CONDSTORE",
        "a OK Done",
        "* NAMESPACE ((\"\" \"/\")) NIL NIL",
        "b OK Done",
        "c BAD Invalid arguments",
    ];
    assert_eq!(heard.lines, expected);
    for over in [Over::Plaintext, Over::Tls] {
        let heard = say(over, b"a ENABLE CONDSTORE\r\nb NAMESPACE\r\nc IDLE\r\n").await;
        let refused = ["a", "b", "c"].map(|tag| format!("{tag} BAD Sign in first"));
        assert_eq!(heard.lines, refused);
    }
}

/// Nobody waits for a name to be told it is of no use.
#[tokio::test]
async fn mailboxes_are_for_who_signed_in() {
    for command in [
        "SELECT INBOX",
        "EXAMINE x",
        "LIST \"\" *",
        "LSUB \"\" *",
        "STATUS INBOX (MESSAGES)",
        "CREATE x",
        "DELETE x",
        "RENAME x y",
        "SUBSCRIBE x",
        "UNSUBSCRIBE x",
        "CLOSE",
        "UNSELECT",
        "CHECK",
        "SELECT",
        "SORT (DATE) UTF-8 ALL",
        "UID THREAD REFERENCES UTF-8 ALL",
        "STORE 1 FLAGS ()",
        "COPY 1 x",
        "MOVE 1 x",
        "EXPUNGE",
        "UID EXPUNGE 1",
    ] {
        for over in [Over::Plaintext, Over::Tls] {
            let heard = say(over, format!("a {command}\r\n").as_bytes()).await;
            assert_eq!(heard.lines, ["a BAD Sign in first"], "{command}");
        }
    }
    for command in ["SELECT", "APPEND INBOX"] {
        let waits = format!("a {command} {{5}}\r\nb NOOP\r\n");
        let refused = ["a BAD No literal is taken here", "b OK Done"];
        let heard = say(Over::Tls, waits.as_bytes()).await;
        assert_eq!(heard.lines, refused, "{command}");
    }
}

#[tokio::test]
async fn what_is_not_served_is_refused_and_nothing_more_is_asked_for() {
    for sent in [
        "IDLE now",
        "UID FETCH 1 FLAGS",
        "X",
        // The peer waits, and is not told to send it.
        "XSORT {3}",
        "XSORT {3+}\r\nabc",
    ] {
        let command = format!("a {sent}\r\n");
        for heard in [
            say(Over::Plaintext, command.as_bytes()).await,
            say(Over::Tls, command.as_bytes()).await,
            say_signed_in(command.as_bytes()).await,
        ] {
            let [answer] = &heard.lines[..] else {
                panic!("{sent}: {:?}", heard.lines);
            };
            assert!(answer.starts_with("a BAD "), "{answer}");
        }
    }
    let again = say_signed_in(b"a LOGIN 7 x\r\nb AUTHENTICATE PLAIN\r\n").await;
    let expected = ["a BAD Already signed in", "b BAD Already signed in"];
    assert_eq!(again.lines, expected);
    let long_tag = "t".repeat(IMAP_TAG_MAX_BYTES);
    for (sent, answer) in [
        (
            format!("{long_tag} NOOP\r\n"),
            format!("{long_tag} OK Done"),
        ),
        (
            format!("{long_tag}t NOOP\r\n"),
            "* BAD No command".to_owned(),
        ),
        ("\r\n".to_owned(), "* BAD No command".to_owned()),
        ("+ NOOP\r\n".to_owned(), "* BAD No command".to_owned()),
        ("a\r\n".to_owned(), "* BAD No command".to_owned()),
        ("a \r\n".to_owned(), "a BAD Unknown command".to_owned()),
        ("{3}\r\n".to_owned(), "* BAD No command".to_owned()),
        (
            "a NOOP x\r\n".to_owned(),
            "a BAD Invalid arguments".to_owned(),
        ),
    ] {
        let heard = say(Over::Tls, sent.as_bytes()).await;
        assert_eq!(heard.lines, [answer], "{sent}");
    }
}

/// A command of `length` bytes, whose literal comes without waiting or not.
fn command_of(length: usize, plus: &str) -> (String, String) {
    let announced = |content: usize| format!("a ID ({{{content}{plus}}}\r\n");
    let after = " NIL)\r\n";
    let around = announced(length).len() + after.len();
    // The digits of the shorter content may be fewer.
    let content = (length - around..length)
        .find(|&content| announced(content).len() + content + after.len() == length)
        .expect("a content");
    (announced(content), "x".repeat(content) + after)
}

#[tokio::test]
async fn a_command_may_be_as_long_as_its_limit_and_no_longer() {
    let served = ["* ID (\"name\" \"Tabellarius\")", "a OK Done"];
    for (is_signed_in, limit) in [
        (false, IMAP_STRANGER_COMMAND_MAX_BYTES),
        (true, IMAP_COMMAND_MAX_BYTES),
    ] {
        let hear = async |sent: String| {
            if is_signed_in {
                say_signed_in(sent.as_bytes()).await
            } else {
                say(Over::Tls, sent.as_bytes()).await
            }
        };
        let (start, rest) = command_of(limit, "+");
        assert_eq!(hear(start + &rest).await.lines, served);
        let (start, rest) = command_of(limit, "");
        let heard = hear(start + &rest).await;
        assert_eq!(heard.lines, [&["+ Go on"], &served[..]].concat());

        // The literal alone is announced here: what follows it takes two
        // bytes at least.
        let (start, _) = command_of(limit - 5 + 1, "");
        let too_large = start.replace('}', "0}");
        let huge = format!("a ID ({{{}}}\r\n", "9".repeat(40));
        for start in [too_large, huge] {
            let heard = hear(start.clone() + "b NOOP\r\n").await;
            let expected = ["a NO [TOOBIG] Literal too large", "b OK Done"];
            assert_eq!(heard.lines, expected, "{start}");
            assert_eq!(heard.events, [Event::LiteralTooLarge]);
            let not_waited = start.replace('}', "+}") + "b NOOP\r\n";
            let heard = hear(not_waited).await;
            assert_eq!(heard.lines, ["* BYE Command too long"], "{start}");
            assert_eq!(heard.events, [Event::CommandTooLong]);
        }

        let line = |length: usize| format!("a X{}\r\n", " ".repeat(length - 5));
        let heard = hear(line(limit)).await;
        assert_eq!(heard.lines, ["a BAD Unknown command"]);
        let heard = hear(line(limit + 1) + "b NOOP\r\n").await;
        assert_eq!(heard.lines, ["* BYE Command too long"]);
        assert_eq!(heard.events, [Event::CommandTooLong]);
    }
}

#[tokio::test]
async fn a_bare_cr_or_lf_closes_the_session() {
    for bare in ["\n", "\r", "\r\r\n", "\n\r\n"] {
        for before in ["", "a NOOP", "a LOGIN {1+}\r\nx \"y\""] {
            let sent = format!("{before}{bare}b NOOP\r\n");
            for heard in [
                say(Over::Plaintext, sent.as_bytes()).await,
                say(Over::Tls, sent.as_bytes()).await,
                say_signed_in(sent.as_bytes()).await,
            ] {
                let expected = ["* BYE A bare CR or LF is not allowed"];
                assert_eq!(heard.lines, expected, "{}", sent.as_bytes().escape_ascii());
                assert_eq!(heard.events, [Event::InvalidFraming]);
            }
        }
    }
}

#[tokio::test]
async fn a_session_ends_with_its_bad_commands_in_a_row() {
    let bad = "a X\r\n".repeat(IMAP_BAD_COMMANDS_MAX - 1);
    let sent = format!("{bad}b NOOP\r\n{bad}c X\r\nd NOOP\r\n");
    let heard = say(Over::Tls, sent.as_bytes()).await;
    assert_eq!(heard.lines.len(), 2 * IMAP_BAD_COMMANDS_MAX + 1);
    assert_eq!(
        heard.lines.last().unwrap(),
        "* BYE Too many invalid commands"
    );
    assert_eq!(heard.events, [Event::TooManyBadCommands]);
}

#[tokio::test]
async fn a_session_ends_with_its_failed_sign_ins() {
    // Whatever comes between them.
    let sent = "a LOGIN 7 x\r\nb NOOP\r\n".repeat(IMAP_FAILED_SIGN_INS_MAX + 1);
    let heard = say(Over::Tls, sent.as_bytes()).await;
    assert_eq!(heard.asked.len(), IMAP_FAILED_SIGN_INS_MAX);
    let expected = "* BYE Too many failed sign-ins";
    assert_eq!(heard.lines.last().unwrap(), expected);
    let [failed @ .., last] = &heard.events[..] else {
        panic!("nothing was counted");
    };
    assert_eq!(failed, [Event::SignInRefused; IMAP_FAILED_SIGN_INS_MAX]);
    assert_eq!(*last, Event::TooManyFailedSignIns);
}

#[tokio::test]
async fn a_peer_that_is_limited_is_told_for_how_long_until_its_session_ends() {
    let sent = format!("a LOGIN {LIMITED} x\r\n").repeat(IMAP_FAILED_SIGN_INS_MAX + 1);
    let heard = say(Over::Tls, sent.as_bytes()).await;
    let (last, before) = heard.lines.split_last().expect("answers");
    // Rounded up: a client that comes back then is not limited again.
    let told = "a NO [LIMIT] Too many sign-ins; try again in 42 seconds";
    assert_eq!(before, [told; IMAP_FAILED_SIGN_INS_MAX]);
    assert_eq!(last, "* BYE Too many failed sign-ins");
    let mut events = vec![Event::SignInLimited; IMAP_FAILED_SIGN_INS_MAX];
    events.push(Event::TooManyFailedSignIns);
    assert_eq!(heard.events, events);
}

/// It has not failed, however often it is told so, and may still sign in.
#[tokio::test]
async fn a_peer_the_server_cannot_judge_is_told_so_and_goes_on() {
    let times = IMAP_FAILED_SIGN_INS_MAX + 1;
    let sent = format!("a LOGIN {UNKNOWN_FOR_NOW} x\r\n").repeat(times);
    let sent = format!("{sent}b LOGIN 7 \"{PASSWORD}\"\r\n");
    let heard = say(Over::Tls, sent.as_bytes()).await;
    let (last, before) = heard.lines.split_last().expect("answers");
    assert_eq!(before, vec!["a NO [UNAVAILABLE] Try again later"; times]);
    assert!(last.starts_with("b OK "), "{last}");
    assert_eq!(heard.events, vec![Event::SignInUnavailable; times]);
}

/// Whatever the way each of the sessions before ended, a panic included.
#[tokio::test(start_paused = true)]
async fn the_places_of_an_account_are_free_once_its_sessions_end() {
    let stage = Stage::default();
    let sign_in = |user: u64| format!("s LOGIN {user} \"{PASSWORD}\"\r\n");
    let of = |user: u64, then: &str| sign_in(user) + then;
    for (sent, stays) in [
        (of(7, ""), false),
        (of(7, "a LOGOUT\r\n"), false),
        (of(7, "\n"), false),
        (of(7, &"a X\r\n".repeat(IMAP_BAD_COMMANDS_MAX)), false),
        (of(7, "a NO"), true),
        (of(HAS_NO_PSEUDONYM, ""), false),
        (of(TAKEN_BACK, ""), true),
    ] {
        // More than there are places, if one was kept.
        for _ in 0..=IMAP_SESSIONS_PER_ACCOUNT_MAX {
            let heard = stage.hear(Over::Tls, &[sent.as_bytes()], stays).await;
            assert!(heard.lines[1].starts_with("s OK "), "{:?}", heard.lines);
        }
    }

    let open = (0..IMAP_SESSIONS_PER_ACCOUNT_MAX).map(|_| {
        let (server, visit) = (stage.server.clone(), stage.visit(()));
        let accounts = stage.accounts.clone();
        tokio::spawn(async move {
            let script = support::Script::new(&[sign_in(7).as_bytes()], true);
            tabellarius_imap::serve(script, visit, &server, &*accounts).await;
        })
    });
    let open: Vec<_> = open.collect();
    tokio::task::yield_now().await;
    let heard = stage.hear(Over::Tls, &[sign_in(7).as_bytes()], false).await;
    let expected = [
        "s NO [LIMIT] Too many sessions",
        "* BYE Too many sessions; close one first",
    ];
    assert_eq!(heard.lines[1..], expected);
    assert_eq!(heard.events, [Event::TooManySessions]);
    let heard = stage.hear(Over::Tls, &[sign_in(8).as_bytes()], false).await;
    assert_eq!(heard.events, [], "another account has its own");
    // A task dropped before its session ends leaves its place too.
    for session in open {
        session.abort();
        assert!(session.await.is_err());
    }
    let heard = stage.hear(Over::Tls, &[sign_in(7).as_bytes()], false).await;
    assert_eq!(heard.events, []);
}

#[tokio::test]
async fn a_panic_ends_its_session_alone() {
    let stage = Stage::default();
    let sent = format!("a LOGIN {PANICS} x\r\n");
    let heard = stage.hear(Over::Tls, &[sent.as_bytes()], false).await;
    assert_eq!(heard.lines[1..], ["* BYE Internal error"]);
    assert_eq!(heard.events, [Event::SessionPanicked]);
    let heard = stage.hear(Over::Tls, &[b"a NOOP\r\n"], false).await;
    assert_eq!(heard.lines[1..], ["a OK Done"]);

    // The counters fail, and the count of the panic with them.
    stage.site.is_broken.store(true, Ordering::Relaxed);
    let heard = stage.hear(Over::Tls, &[b"\n"], false).await;
    assert_eq!(heard.lines[1..], ["* BYE Internal error"]);
}

#[tokio::test]
async fn the_logs_name_the_client_and_hold_no_command() {
    let (lines, _guard) = logs::Lines::capture();
    let stage = Stage::default();
    let secret = "s3cr3t-w0rd";
    for sent in [
        format!("a LOGIN 7 {secret}\r\nb LOGIN {secret}\r\nc {secret}\r\n"),
        format!("a LOGIN 7 {{99999}}\r\n{secret}\n"),
        format!("a LOGIN {PANICS} {secret}\r\n"),
    ] {
        for over in [Over::Plaintext, Over::Tls] {
            stage.hear(over, &[sent.as_bytes()], false).await;
        }
    }
    assert_eq!(lines.take(), "", "nobody signed in");

    let long = "n".repeat(ACTOR_TEXT_MAX_BYTES + 1);
    let before = "a ID (\"name\" \"of before\")\r\n";
    let sent = format!(
        "{before}b LOGIN 7 \"{PASSWORD}\"\r\n\
         c ID (\"version\" {{4+}}\r\n1\r\n2 \"Name\" \"{long}\" \"os\" \"{secret}\")\r\n"
    );
    stage.hear(Over::Tls, &[sent.as_bytes()], false).await;
    let logged = lines.take();
    assert_eq!(logged.lines().count(), 1, "{logged}");
    for part in [
        "IMAP session ended",
        "account-pseudonym",
        "1  2",
        &long[1..],
    ] {
        assert!(logged.contains(part), "{part}: {logged}");
    }
    for part in [secret, PASSWORD, &long, "of before", "LOGIN"] {
        assert!(!logged.contains(part), "{part}: {logged}");
    }
}

/// The names of the capabilities are atoms, each of its own.
#[test]
fn every_capability_has_a_name_of_its_own() {
    let names: std::collections::BTreeSet<_> =
        Capability::ALL.iter().map(|one| one.name()).collect();
    assert_eq!(names.len(), Capability::ALL.len());
    assert!(names.iter().all(|name| name.bytes().all(is_atom_char)));
}
