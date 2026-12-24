//! What changes for a client that enables `IMAP4rev2` (RFC 9051), and for no
//! other.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use client::{Client, Site, user};
use tabellarius_store::{DatabaseName, MailboxKey};
use tokio::io::AsyncWriteExt;

const ENABLE: &str = "ENABLE IMAP4rev2";
/// The same name twice: as the store has it, and with an accent of its own.
const COMPOSED: &str = "Entw\u{fc}rfe";
const DECOMPOSED: &str = "Entwu\u{308}rfe";

/// A client that enabled `IMAP4rev2`.
async fn enabled(site: &Site) -> Client {
    let mut client = site.client().await;
    assert_eq!(client.hear(ENABLE).await, ["* ENABLED IMAP4rev2"]);
    client
}

/// `LIST` of the Mailbox `name`, past ASCII, that was called `old_name`.
fn renamed(attributes: &str, name: &str, old_name: &str) -> String {
    let length = name.len();
    format!("* LIST ({attributes}) \"/\" {{{length}}}\r\n{name} (\"OLDNAME\" (\"{old_name}\"))")
}

/// The lines of `told` that are lists.
fn lists(told: &[String]) -> Vec<&str> {
    let told = told.iter().map(String::as_str);
    told.filter(|line| line.starts_with("* LIST")).collect()
}

/// What is told of a Mailbox and of a search that RFC 9051 has no more, or
/// has in another way.
const OF_REV1: [&str; 3] = ["* 0 RECENT", "* OK [UNSEEN 1] Not read yet", "* SEARCH 1 2"];
const OF_REV2: [&str; 2] = [
    "* LIST (\\HasNoChildren \\Subscribed) \"/\" INBOX",
    "* ESEARCH (TAG \"t\") ALL 1:2",
];

#[tokio::test]
async fn a_client_is_answered_as_rfc_3501_has_it_until_it_enables_the_other() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[], &[]]).await;
    let mut client = site.client().await;
    for (enables, there, absent) in [
        // Another extension does not enable it, nor does the case matter.
        ("ENABLE CONDSTORE UTF8=ACCEPT", &OF_REV1[..], &OF_REV2[..]),
        ("ENABLE imap4REV2", &OF_REV2, &OF_REV1),
    ] {
        client.hear(enables).await;
        let mut told = client.hear("SELECT INBOX").await;
        told.extend(client.hear("SEARCH ALL").await);
        for line in there {
            assert!(told.iter().any(|told| told == line), "{line}: {told:?}");
        }
        for line in absent {
            assert!(!told.iter().any(|told| told == line), "{line}: {told:?}");
        }
    }
    // What the client asks for by its name is there still (RFC 9051, appendix
    // A).
    let told = client.hear("STATUS INBOX (MESSAGES RECENT)").await;
    assert_eq!(told, ["* STATUS INBOX (MESSAGES 2 RECENT 0)"]);
    let told = client.hear("SEARCH OLD").await;
    assert_eq!(told, ["* ESEARCH (TAG \"t\") ALL 1:2"]);
    for none in ["SEARCH RECENT", "SEARCH NEW"] {
        assert_eq!(client.hear(none).await, ["* ESEARCH (TAG \"t\")"]);
    }
}

/// The server offers the same before and after (RFC 9051, section 6.3.1), and
/// each answer to `ENABLE` tells what that one enabled.
#[tokio::test]
async fn enabling_the_revision_changes_no_capability() {
    let site = Site::open().await;
    let mut client = site.client().await;
    let before = client.hear("CAPABILITY").await;
    let told = client.hear("ENABLE CONDSTORE X IMAP4rev2").await;
    assert_eq!(told, ["* ENABLED IMAP4rev2 CONDSTORE"]);
    assert_eq!(client.hear("CAPABILITY").await, before);
    assert_eq!(client.hear("ENABLE QRESYNC").await, ["* ENABLED QRESYNC"]);
}

/// RFC 9051, section 6.4.4.
#[tokio::test]
async fn a_search_is_answered_with_esearch_alone() {
    let site = Site::open().await;
    site.mail
        .append(user(), "INBOX", &[&["$seen"], &[], &["$seen"], &[]])
        .await;
    let mut client = enabled(&site).await;
    client.hear("SELECT INBOX").await;
    client.hear("UID STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    client.hear("EXPUNGE").await;
    for (command, expected) in [
        ("SEARCH ALL", "* ESEARCH (TAG \"t\") ALL 1:3"),
        ("SEARCH UNSEEN", "* ESEARCH (TAG \"t\") ALL 1,3"),
        ("UID SEARCH ALL", "* ESEARCH (TAG \"t\") UID ALL 2:4"),
        ("SEARCH FLAGGED", "* ESEARCH (TAG \"t\")"),
        ("SEARCH RETURN () SEEN", "* ESEARCH (TAG \"t\") ALL 2"),
        ("SEARCH RETURN (COUNT) ALL", "* ESEARCH (TAG \"t\") COUNT 3"),
    ] {
        assert_eq!(client.hear(command).await, [expected], "{command}");
    }
    // What is found is saved when that is asked for, and then alone.
    assert_eq!(client.ask("SEARCH RETURN (SAVE) SEEN").await, "OK Done");
    let told = client.hear("SEARCH $").await;
    assert_eq!(told, ["* ESEARCH (TAG \"t\") ALL 2"]);
    // The MODSEQ has its place in there too (RFC 7162, section 3.1.10).
    let (told, _) = client.say("SEARCH MODSEQ 1").await;
    let modseq = told[0].strip_prefix("* ESEARCH (TAG \"t\") ALL 1:3 MODSEQ ");
    let modseq = modseq.and_then(|modseq| modseq.parse::<u64>().ok());
    assert!(modseq.is_some(), "{told:?}");
}

/// `UTF8=ACCEPT` forbids it, but does not extend RFC 9051 (RFC 9755,
/// abstract), which has it (section 6.4.4).
#[tokio::test]
async fn a_charset_is_named_whatever_else_is_enabled() {
    let site = Site::open().await;
    let mut client = enabled(&site).await;
    client.hear("SELECT INBOX").await;
    for enables in ["ENABLE IMAP4rev2", "ENABLE UTF8=ACCEPT"] {
        client.hear(enables).await;
        let told = client.hear("SEARCH CHARSET UTF-8 ALL").await;
        assert_eq!(told, ["* ESEARCH (TAG \"t\")"]);
        let refused = client.ask("SEARCH CHARSET KOI8-R ALL").await;
        assert!(refused.starts_with("NO [BADCHARSET "), "{refused}");
    }
}

/// RFC 9051, section 5.1: the names are in UTF-8, and modified UTF-7 is a name
/// like any other.
#[tokio::test]
async fn names_and_headers_are_in_utf8() {
    let site = Site::open().await;
    let mut client = site.client().await;
    let message = "Subject: caf\u{e9}\r\n\r\nx".as_bytes();
    let (_, refused) = client.append("APPEND INBOX", message).await;
    assert!(refused.starts_with("NO [CANNOT] "), "{refused}");
    client.hear(ENABLE).await;
    let (_, added) = client.append("APPEND INBOX", message).await;
    assert!(added.starts_with("OK "), "{added}");

    client.hear(&format!("CREATE \"{COMPOSED}\"")).await;
    client.hear("CREATE &APw-").await;
    site.mail.mailbox(user(), COMPOSED).await;
    site.mail.mailbox(user(), "&APw-").await;
    let literal = format!("{{{}}}\r\n{COMPOSED}", COMPOSED.len());
    let told = client.hear(&format!("LIST \"\" \"{COMPOSED}\"")).await;
    assert_eq!(told, [format!("* LIST (\\HasNoChildren) \"/\" {literal}")]);
    let told = client
        .hear(&format!("STATUS \"{COMPOSED}\" (MESSAGES)"))
        .await;
    assert_eq!(told, [format!("* STATUS {literal} (MESSAGES 0)")]);
}

/// RFC 9051 (section 7.5.2) has it as a `message/rfc822`, and RFC 3501 as any
/// other file (RFC 9755, section 6).
#[tokio::test]
async fn a_message_in_utf8_that_is_forwarded_is_looked_into() {
    let site = Site::open().await;
    let forwarded = "Content-Type: message/global\r\n\r\nSubject: x\r\n\r\nab";
    let mail = forwarded.as_bytes();
    site.mail.deliver(user(), "INBOX", mail, |_| {}).await;
    let text = "(\"text\" \"plain\" NIL NIL NIL \"7bit\" 2 0)";
    let nobody = "NIL NIL NIL NIL NIL NIL NIL NIL";
    let opened =
        format!("(\"message\" \"global\" NIL NIL NIL \"7bit\" 16 (NIL \"x\" {nobody}) {text} 2)");
    let closed = "(\"application\" \"octet-stream\" NIL NIL NIL \"7bit\" 16)".to_owned();
    for (enables, expected) in [
        ("ENABLE CONDSTORE", &closed),
        ("ENABLE UTF8=ACCEPT", &opened),
        (ENABLE, &opened),
    ] {
        let mut client = site.client().await;
        client.hear(enables).await;
        client.hear("SELECT INBOX").await;
        let told = client.hear("FETCH 1 BODY").await;
        assert_eq!(told, [format!("* 1 FETCH (BODY {expected})")], "{enables}");
        // What is in it is there for whoever asks.
        let told = client.hear("FETCH 1 BODY.PEEK[1.1]").await;
        assert_eq!(told.len(), 1, "{told:?}");
    }
}

/// RFC 9051, section 6.3.2: always, and with what is true of the Mailbox.
#[tokio::test]
async fn the_mailbox_that_is_selected_is_listed() {
    let site = Site::open().await;
    let mut client = enabled(&site).await;
    client.hear("CREATE Work/2026").await;
    client.hear("CREATE \"a \\\\ b\"").await;
    client.hear("UNSUBSCRIBE Work").await;
    for (name, expected) in [
        ("INBOX", "(\\HasNoChildren \\Subscribed) \"/\" INBOX"),
        (
            "iNbOx",
            "(\\HasNoChildren \\Subscribed) \"/\" INBOX (\"OLDNAME\" (\"iNbOx\"))",
        ),
        ("Work", "(\\HasChildren) \"/\" Work"),
        (
            "Work/2026",
            "(\\HasNoChildren \\Subscribed) \"/\" Work/2026",
        ),
        ("Sent", "(\\HasNoChildren \\Subscribed \\Sent) \"/\" Sent"),
        (
            "\"a \\\\ b\"",
            "(\\HasNoChildren \\Subscribed) \"/\" \"a \\\\ b\"",
        ),
    ] {
        for command in ["SELECT", "EXAMINE"] {
            let told = client.hear(&format!("{command} {name}")).await;
            assert_eq!(lists(&told), [format!("* LIST {expected}")], "{name}");
        }
    }
    // Nothing is said of one that is not there.
    let (told, answer) = client.say("SELECT Nowhere").await;
    assert!(answer.starts_with("NO [NONEXISTENT] "), "{answer}");
    assert_eq!(lists(&told), [""; 0]);
}

/// RFC 9051, sections 6.3.4 to 6.3.6, 6.3.12 and 6.3.9.7.
#[tokio::test]
async fn a_name_in_another_form_is_told_with_the_one_that_is_kept() {
    let site = Site::open().await;
    let mut client = enabled(&site).await;
    let subscribed = "\\HasNoChildren \\Subscribed";

    let told = client.hear(&format!("CREATE \"{DECOMPOSED}\"")).await;
    assert_eq!(told, [renamed(subscribed, COMPOSED, DECOMPOSED)]);
    for command in ["SELECT", "EXAMINE"] {
        let told = client.hear(&format!("{command} \"{DECOMPOSED}\"")).await;
        assert_eq!(lists(&told), [renamed(subscribed, COMPOSED, DECOMPOSED)]);
    }
    client.hear("UNSELECT").await;
    let append = format!("APPEND \"{DECOMPOSED}\"");
    let (told, answer) = client.append(&append, b"Subject: x\r\n\r\nx").await;
    assert!(answer.starts_with("OK [APPENDUID "), "{answer}");
    assert_eq!(told, [renamed(subscribed, COMPOSED, DECOMPOSED)]);

    // Either name of the two is enough, and the old one is what the client
    // called it.
    let told = client.hear(&format!("RENAME \"{DECOMPOSED}\" a")).await;
    let expected = format!("* LIST ({subscribed}) \"/\" a (\"OLDNAME\" (\"{DECOMPOSED}\"))");
    assert_eq!(told, [expected]);
    let told = client.hear(&format!("RENAME a \"{DECOMPOSED}\"")).await;
    assert_eq!(told, [renamed(subscribed, COMPOSED, "a")]);

    let told = client.hear(&format!("DELETE \"{DECOMPOSED}\"")).await;
    assert_eq!(told, [renamed("\\NonExistent", COMPOSED, DECOMPOSED)]);
    let key = MailboxKey::Name(mail_store::named(COMPOSED));
    let found = site.mail.store.mailbox(user(), key).await.expect("read");
    assert_eq!(found, None);
}

/// The message goes where the client meant it to, and it is told the name that
/// has now.
#[tokio::test]
async fn a_mailbox_renamed_under_an_append_is_told_by_both_names() {
    let site = Site::open().await;
    let (mut client, mut other) = (enabled(&site).await, site.client().await);
    client.hear("CREATE a").await;
    client.send("APPEND a {1}").await;
    assert_eq!(client.response().await, "+ Go on");
    other.hear("RENAME a b").await;
    let rest = b"x\r\n";
    client.stream.write_all(rest).await.expect("sent");
    let (told, answer) = client.told().await;
    assert!(answer.starts_with("OK [APPENDUID "), "{answer}");
    let subscribed = "\\HasNoChildren \\Subscribed";
    let expected = format!("* LIST ({subscribed}) \"/\" b (\"OLDNAME\" (\"a\"))");
    assert_eq!(told, [expected]);
}

/// The name and the messages are read one after the other.
#[tokio::test]
async fn a_mailbox_renamed_under_a_select_is_told_by_both_names() {
    let site = Site::open().await;
    let (mut client, mut other) = (enabled(&site).await, site.client().await);
    client.hear("CREATE a").await;
    let renames = async {
        loop {
            other.hear("RENAME a b").await;
            other.hear("RENAME b a").await;
        }
    };
    let selects = async {
        let as_it_is = "* LIST (\\HasNoChildren \\Subscribed) \"/\" a".to_owned();
        let renamed = as_it_is.replace("\" a", "\" b (\"OLDNAME\" (\"a\"))");
        for _ in 0..1_500 {
            let (told, answer) = client.say("SELECT a").await;
            if answer.starts_with("OK ") {
                let [told] = lists(&told)[..] else {
                    panic!("{told:?}");
                };
                assert!([&as_it_is, &renamed].contains(&&told.to_owned()), "{told}");
            }
        }
    };
    tokio::select! {
        () = renames => {}
        () = selects => {}
    }
}

/// What is quoted in a name is quoted in the old one.
#[tokio::test]
async fn an_old_name_is_told_as_the_client_can_write_it() {
    let site = Site::open().await;
    let mut client = enabled(&site).await;
    let name = format!(r#""{DECOMPOSED} \\ \"b\"""#);
    client.hear(&format!("CREATE {name}")).await;
    let told = client.hear(&format!("RENAME {name} c")).await;
    let subscribed = "\\HasNoChildren \\Subscribed";
    let expected = format!("* LIST ({subscribed}) \"/\" c (\"OLDNAME\" ({name}))");
    assert_eq!(told, [expected]);
}

/// Neither grammar has one, whatever is enabled (RFC 9755, section 3). A
/// literal may hold anything, and names nothing then.
#[tokio::test]
async fn a_quoted_string_that_is_not_utf8_is_malformed() {
    let site = Site::open().await;
    let mut client = site.client().await;
    for enables in ["ENABLE CONDSTORE", "ENABLE UTF8=ACCEPT", ENABLE] {
        client.hear(enables).await;
        client.hear("SELECT INBOX").await;
        for (command, is_malformed) in [
            (&b"SELECT \"caf\xe9\""[..], true),
            (b"UNSUBSCRIBE \"caf\xe9\"", true),
            (b"LIST \"\" \"caf\xe9\"", true),
            (b"APPEND \"caf\xe9\" {1+}\r\nx", true),
            (b"STATUS {4+}\r\ncaf\xe9 (MESSAGES)", false),
        ] {
            let sent = [b"t ", command, b"\r\n"].concat();
            client.stream.write_all(&sent).await.expect("sent");
            let (_, answer) = client.told().await;
            let expected = if is_malformed { "BAD " } else { "NO " };
            assert!(
                answer.starts_with(expected),
                "{enables}, {}: {answer}",
                command.escape_ascii()
            );
        }
    }
}

#[tokio::test]
async fn nothing_is_told_of_a_name_that_is_kept_as_it_is_nor_of_what_failed() {
    let site = Site::open().await;
    let mut client = enabled(&site).await;
    let name = format!("\"{COMPOSED}\"");
    for command in [
        // The separator at the end says something else, and is no other name.
        "CREATE a/".to_owned(),
        format!("CREATE {name}"),
        format!("RENAME {name} b"),
        "DELETE b".to_owned(),
    ] {
        assert_eq!(client.hear(&command).await, [""; 0], "{command}");
    }
    client.hear(&format!("CREATE {name}")).await;
    for command in [
        format!("CREATE \"{DECOMPOSED}\""),
        format!("RENAME a \"{DECOMPOSED}\""),
        "DELETE inbox".to_owned(),
        "RENAME inbox c".to_owned(),
    ] {
        let answer = client.ask(&command).await;
        assert!(answer.starts_with("NO "), "{command}: {answer}");
    }
    let answer = client.ask("APPEND inbox {0}").await;
    assert!(answer.starts_with("NO [CANNOT] "), "{answer}");
}

/// The others would not know what an answer they did not ask for is.
#[tokio::test]
async fn a_client_that_did_not_enable_it_is_told_no_other_name() {
    let site = Site::open().await;
    let mut client = site.client().await;
    client.hear("ENABLE UTF8=ACCEPT").await;
    for command in ["CREATE", "SELECT", "EXAMINE"] {
        let told = client.hear(&format!("{command} \"{DECOMPOSED}\"")).await;
        assert_eq!(lists(&told), [""; 0], "{command}");
    }
    let (told, _) = client.append("APPEND inbox", b"Subject: x\r\n\r\nx").await;
    assert_eq!(told, [""; 0]);
    client.hear("UNSELECT").await;
    for command in [
        format!("RENAME \"{DECOMPOSED}\" a"),
        "RENAME a b".to_owned(),
        "DELETE b".to_owned(),
    ] {
        assert_eq!(client.hear(&command).await, [""; 0], "{command}");
    }
}

/// The Mailbox was created: that it cannot be listed does not change it.
#[tokio::test]
async fn a_command_that_was_done_does_not_fail_for_its_list() {
    let site = Site::open().await;
    let mut client = enabled(&site).await;
    let store = &site.mail.store;
    // What tells of a new Mailbox alone reads the table of the subscriptions.
    let broken = "ALTER TABLE unsubscribed RENAME COLUMN mailbox_id TO other".to_owned();
    let database = DatabaseName::Account(user());
    store.tamper(database, broken).await.expect("changed");
    let (told, answer) = client.say(&format!("CREATE \"{DECOMPOSED}\"")).await;
    assert_eq!((told, answer.as_str()), (Vec::new(), "OK Done"));
}
