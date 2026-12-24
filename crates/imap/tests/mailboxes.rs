//! The Mailboxes of an account as its clients see them: the lists, the
//! folders, the selected Mailbox and what others change there.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;

use client::{Client, Site, USER, user};
use imap_codec::ResponseCodec;
use imap_codec::decode::Decoder;
use imap_types::fetch::MessageDataItem;
use imap_types::flag::FlagFetch;
use imap_types::response::{Data, Response};
use mail_store::{MailStore, empty_store, named};
use support::Stage;
use tabellarius_imap::Event;
use tabellarius_store::{DatabaseName, FlagAction, MailboxKey, MailboxOp};
use tabellarius_types::limits::{
    IMAP_LIST_BELOW_COST, IMAP_LIST_COST_MAX, IMAP_LIST_PATTERN_MAX_BYTES, IMAP_LIST_PATTERNS_MAX,
    IMAP_SESSIONS_PER_ACCOUNT_MAX, MAIL_OP_MESSAGES_MAX, MAIL_PAGE_MESSAGES_MAX,
    MAIL_SLICE_ROWS_MAX, MAILBOX_LEVELS_MAX, MAILBOX_NAME_MAX_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CLOSED: &str = "* OK [CLOSED] The one before is closed";
const FLAGS: &str = "\\Answered \\Flagged \\Draft \\Seen \\Deleted";

#[tokio::test]
async fn a_selected_mailbox_is_described_as_it_is() {
    let site = Site::open().await;
    site.mail
        .append(user(), "INBOX", &[&["$seen"], &[], &["$flagged"]])
        .await;
    let mut client = site.client().await;
    let (told, answer) = client.say("SELECT inbox").await;
    assert_eq!(answer, "OK [READ-WRITE] Selected");
    assert!(
        told[0].starts_with(&format!("* FLAGS ({FLAGS} $forwarded ")),
        "{}",
        told[0]
    );
    assert!(
        told[1].starts_with(&format!("* OK [PERMANENTFLAGS ({FLAGS} ")),
        "{}",
        told[1]
    );
    assert!(told[1].ends_with(" \\*)] These are kept"), "{}", told[1]);
    let key = MailboxKey::Name(named("Inbox"));
    let inbox = site.mail.store.mailbox(user(), key).await.expect("read");
    let inbox = inbox.expect("there");
    let rest = [
        "* 3 EXISTS",
        "* 0 RECENT",
        "* OK [UNSEEN 2] Not read yet",
        &format!("* OK [UIDVALIDITY {}] Valid", inbox.uid_validity),
        "* OK [UIDNEXT 4] Expected",
        &format!(
            "* OK [HIGHESTMODSEQ {}] Told up to there",
            inbox.highest_modseq
        ),
    ];
    assert_eq!(told[2..], rest);

    let (mut told, answer) = client.say("EXAMINE Sent").await;
    assert_eq!(answer, "OK [READ-ONLY] Selected");
    assert_eq!(told.remove(0), CLOSED);
    assert_eq!(told[1], "* OK [PERMANENTFLAGS ()] These are kept");
    assert_eq!(told[2], "* 0 EXISTS");
    assert!(!told.iter().any(|line| line.contains("UNSEEN")), "{told:?}");
    client.leave().await;
    assert_eq!(site.events(), []);
}

/// Whether the session has a Mailbox selected, as `CHECK` tells it.
async fn has_selected(client: &mut Client) -> bool {
    match client.ask("CHECK").await.as_str() {
        "OK Done" => true,
        "BAD No Mailbox is selected" => false,
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn a_mailbox_is_selected_until_it_is_closed_or_another_is_asked_for() {
    let site = Site::open().await;
    let mut client = site.client().await;
    assert!(!has_selected(&mut client).await);
    for close in ["CLOSE", "UNSELECT"] {
        assert_eq!(client.ask(close).await, "BAD No Mailbox is selected");
        client.hear("SELECT INBOX").await;
        assert!(has_selected(&mut client).await);
        assert_eq!(client.ask(close).await, "OK Done");
        assert!(!has_selected(&mut client).await);
    }
    let missing = "NO [NONEXISTENT] There is no such Mailbox";
    for name in [
        "Nowhere",
        "\"\"",
        "a//b",
        "&",
        "caf&AOk-",
        "\"caf\u{e9}\"",
        "sent",
    ] {
        client.hear("SELECT INBOX").await;
        let heard = client.say(&format!("SELECT {name}")).await;
        let expected = (vec![CLOSED.to_owned()], missing.to_owned());
        assert_eq!(heard, expected, "{name}");
        assert!(!has_selected(&mut client).await, "{name}");
    }
    // What is no command leaves things as they are.
    client.hear("SELECT INBOX").await;
    let refused = client.ask("SELECT Sent (CONDSTOR)").await;
    assert_eq!(refused, "BAD Invalid arguments");
    assert!(has_selected(&mut client).await);
}

/// What others do is told after any command, before its answer.
#[tokio::test]
async fn changes_are_told_after_any_command() {
    let site = Site::open().await;
    let mut client = site.client().await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let flag = |uids: &'static [u32], keywords: &'static [&'static str], deleted| {
        let change = (FlagAction::Add, keywords, deleted);
        site.mail.flag(user(), inbox, uids, change)
    };
    site.mail.append(user(), "INBOX", &[&[][..]; 4]).await;
    client.hear("SELECT INBOX").await;

    for (command, told) in [
        ("NOOP", ""),
        ("CHECK", ""),
        ("CAPABILITY", "* CAPABILITY "),
        ("ID NIL", "* ID "),
        ("NAMESPACE", "* NAMESPACE "),
        ("ENABLE X", "* ENABLED"),
        ("STATUS Sent (RECENT)", "* STATUS "),
        ("LIST \"\" Sent", "* LIST "),
        ("LSUB \"\" Sent", "* LSUB "),
        ("UNSUBSCRIBE Nowhere", ""),
    ] {
        let mark = FlagAction::Add;
        site.mail
            .flag(user(), inbox, &[2], (mark, &["$seen"], false))
            .await;
        let heard = client.hear(command).await;
        let changed = "* 2 FETCH (UID 2 FLAGS (\\Seen))";
        assert!(
            heard.iter().any(|line| line == changed),
            "{command}: {heard:?}"
        );
        let own = heard.iter().find(|line| *line != changed);
        let is_there = own.map_or(told.is_empty(), |line| line.starts_with(told));
        assert!(is_there, "{command}: {heard:?}");
        assert_eq!(client.hear("NOOP").await, [""; 0], "told once");
        let clear = FlagAction::Remove;
        site.mail
            .flag(user(), inbox, &[2], (clear, &["$seen"], false))
            .await;
        assert_eq!(client.hear("NOOP").await, ["* 2 FETCH (UID 2 FLAGS ())"]);
    }

    // One that a client does not know yet has no flags to tell. The removals
    // come first, the highest first.
    site.mail
        .act(user(), [MailboxOp::remove_messages(inbox, vec![1, 3])])
        .await;
    flag(&[2, 3, 4], &["$flagged"], true).await;
    site.mail.append(user(), "INBOX", &[&[], &[]]).await;
    flag(&[5], &["$answered"], false).await;
    let expected = [
        "* 3 EXPUNGE",
        "* 1 EXPUNGE",
        "* 1 FETCH (UID 2 FLAGS (\\Flagged \\Deleted))",
        "* 2 FETCH (UID 4 FLAGS (\\Flagged \\Deleted))",
        "* 4 EXISTS",
    ];
    assert_eq!(client.hear("NOOP").await, expected);
    // One that came and left meanwhile was never there.
    site.mail.append(user(), "INBOX", &[&[]]).await;
    site.mail
        .act(user(), [MailboxOp::remove_messages(inbox, vec![7])])
        .await;
    assert_eq!(client.hear("NOOP").await, [""; 0]);

    // A label is told of before a message has it, once.
    flag(&[6], &["work"], false).await;
    let heard = client.hear("NOOP").await;
    assert_eq!(heard.len(), 3, "{heard:?}");
    assert!(
        heard[0].starts_with("* FLAGS (") && heard[0].ends_with(" work)"),
        "{heard:?}"
    );
    assert!(heard[1].contains(" work \\*)]"), "{heard:?}");
    assert_eq!(heard[2], "* 4 FETCH (UID 6 FLAGS (work))");
    flag(&[5], &["work"], false).await;
    let expected = ["* 3 FETCH (UID 5 FLAGS (\\Answered work))"];
    assert_eq!(client.hear("NOOP").await, expected);
}

/// More than a page and than a slice at once, with a client that reads little
/// at a time.
#[tokio::test]
async fn many_changes_are_told_whole() {
    let site = Site::open().await;
    let count = u32::try_from(MAIL_PAGE_MESSAGES_MAX + 2 * MAIL_SLICE_ROWS_MAX).expect("small");
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    site.mail
        .append(user(), "INBOX", &vec![&[][..]; count as usize])
        .await;
    assert_eq!(client.hear("NOOP").await, [format!("* {count} EXISTS")]);
    let all: Vec<u32> = (1..=count).collect();
    site.mail
        .flag(user(), inbox, &all, (FlagAction::Add, &["$seen"], false))
        .await;
    let changed = |uid| format!("* {uid} FETCH (UID {uid} FLAGS (\\Seen))");
    let expected: Vec<_> = all.iter().map(changed).collect();
    assert_eq!(client.hear("NOOP").await, expected);
    site.mail
        .act(user(), [MailboxOp::remove_messages(inbox, all)])
        .await;
    let heard = client.hear("NOOP").await;
    let mut left: Vec<u32> = (1..=count).collect();
    for line in &heard {
        let number = line
            .strip_prefix("* ")
            .and_then(|line| line.strip_suffix(" EXPUNGE"));
        let number: usize = number.expect(line).parse().expect(line);
        left.remove(number - 1);
    }
    assert_eq!(left, [0; 0]);
}

#[tokio::test]
async fn a_mailbox_that_others_rename_stays_selected_and_one_they_delete_does_not() {
    let site = Site::open().await;
    let mut client = site.client().await;
    let mut other = site.client().await;
    other.hear("CREATE Work").await;
    site.mail.append(user(), "Work", &[&[], &[]]).await;
    client.hear("SELECT Work").await;
    other.hear("RENAME Work Done").await;
    let work = site.mail.mailbox(user(), "Done").await;
    let change = (FlagAction::Add, &["$seen"][..], false);
    site.mail.flag(user(), work, &[2], change).await;
    let expected = ["* 2 FETCH (UID 2 FLAGS (\\Seen))"];
    assert_eq!(client.hear("NOOP").await, expected);

    let gone = "NO [NONEXISTENT] The selected Mailbox was deleted";
    for command in ["NOOP", "CHECK"] {
        other.hear("DELETE Done").await;
        assert_eq!(client.ask(command).await, gone, "{command}");
        assert!(!has_selected(&mut client).await);
        other.hear("CREATE Done").await;
        client.hear("SELECT Done").await;
    }
    // Another command is done all the same, and the client warned.
    other.hear("DELETE Done").await;
    let heard = client.hear("NAMESPACE").await;
    assert_eq!(heard.len(), 2, "{heard:?}");
    assert!(heard.contains(&format!("* {gone}")), "{heard:?}");
    assert_eq!(client.hear("NAMESPACE").await.len(), 1, "warned once");
    assert_eq!(client.ask("CHECK").await, gone);
    assert_eq!(client.ask("CHECK").await, "BAD No Mailbox is selected");
    // One of the same name is another one, and closing asks for nothing.
    for close in ["CLOSE", "UNSELECT"] {
        other.hear("CREATE Done").await;
        client.hear("SELECT Done").await;
        other.hear("DELETE Done").await;
        assert_eq!(client.ask(close).await, "OK Done");
    }
}

#[tokio::test]
async fn folders_are_created_renamed_and_deleted_or_refused_with_a_code() {
    let site = Site::open().await;
    let mut client = site.client().await;
    let too_long = "x".repeat(MAILBOX_NAME_MAX_BYTES + 1);
    for (command, answer) in [
        ("CREATE Work/2026/", "OK Done"),
        ("CREATE Work", "NO [ALREADYEXISTS]"),
        ("CREATE iNBOX", "NO [ALREADYEXISTS]"),
        ("CREATE inbox/Lists", "OK Done"),
        ("CREATE a//b", "NO [CANNOT]"),
        ("CREATE \"\"", "NO [CANNOT]"),
        (
            "CREATE \"caf\u{e9}\"",
            "NO [CANNOT] The name is not in modified UTF-7",
        ),
        (&format!("CREATE {too_long}"), "NO [CANNOT]"),
        // Literals that the client waits to send, and one that ends a line.
        ("CREATE {8+}\r\nIn a box", "OK Done"),
        ("CREATE {3+}\r\na\r\n", "NO [CANNOT]"),
        ("RENAME Work Archive", "NO [ALREADYEXISTS]"),
        ("RENAME Work Work/Below", "NO [CANNOT]"),
        ("RENAME Nowhere Somewhere", "NO [NONEXISTENT]"),
        ("RENAME INBOX Old", "NO [CANNOT]"),
        ("RENAME Sent Trash/Sent", "NO [CANNOT]"),
        ("RENAME Work a//b", "NO [CANNOT]"),
        ("RENAME Work Job", "OK Done"),
        ("DELETE Work", "NO [NONEXISTENT]"),
        ("DELETE Job", "NO [HASCHILDREN]"),
        ("DELETE Job/2026", "OK Done"),
        ("DELETE Job", "OK Done"),
        ("DELETE INBOX", "NO [CANNOT]"),
        ("DELETE Trash", "NO [CANNOT]"),
        ("SUBSCRIBE Nowhere", "NO [NONEXISTENT]"),
        ("UNSUBSCRIBE Job", "OK Done"),
        ("CREATE x (USE (\\Sent))", "NO [USEATTR]"),
        ("CREATE Memos (USE (\\Snoozed))", "NO [USEATTR]"),
        ("CREATE Memos (USE (\\Memos \\Sent))", "NO [USEATTR]"),
        ("CREATE Memos (USE (\\memos))", "OK Done"),
        ("CREATE Plain (USE ())", "OK Done"),
    ] {
        let heard = client.ask(command).await;
        assert!(heard.starts_with(answer), "{command}: {heard}");
    }
    let mailboxes = site.mail.store.mailboxes(user()).await.expect("read");
    let names: Vec<_> = mailboxes.iter().map(|one| one.name.as_str()).collect();
    let expected = [
        "Archive",
        "Drafts",
        "In a box",
        "Inbox",
        "Inbox/Lists",
        "Junk",
        "Memos",
        "Plain",
        "Sent",
        "Trash",
    ];
    assert_eq!(names, expected);
    assert_eq!(site.events(), []);
}

#[tokio::test]
async fn a_large_mailbox_is_deleted_whole() {
    let site = Site::open().await;
    let mut client = site.client().await;
    client.hear("CREATE Work").await;
    let count = 2 * MAIL_OP_MESSAGES_MAX as u64 + 1;
    site.mail.fill(user(), "Work", count).await;
    assert_eq!(client.ask("DELETE Work").await, "OK Done");
    let answer = client.ask("SELECT Work").await;
    assert!(answer.starts_with("NO [NONEXISTENT]"), "{answer}");
}

#[tokio::test]
async fn a_status_has_the_items_asked_for_in_their_order() {
    let site = Site::open().await;
    site.mail
        .append(user(), "Sent", &[&["$seen"], &[], &[]])
        .await;
    let sent = site.mail.mailbox(user(), "Sent").await;
    let change = (FlagAction::Add, &[][..], true);
    site.mail.flag(user(), sent, &[3], change).await;
    let key = MailboxKey::Id(sent);
    let found = site.mail.store.mailbox(user(), key).await.expect("read");
    let found = found.expect("there");
    let mut client = site.client().await;
    let every = [
        ("MESSAGES", "3".to_owned()),
        ("RECENT", "0".to_owned()),
        ("UIDNEXT", "4".to_owned()),
        ("UIDVALIDITY", found.uid_validity.to_string()),
        ("UNSEEN", "2".to_owned()),
        ("DELETED", "1".to_owned()),
        ("DELETED-STORAGE", "10".to_owned()),
        ("SIZE", "30".to_owned()),
        ("HIGHESTMODSEQ", found.highest_modseq.to_string()),
    ];
    for (item, value) in &every {
        let heard = client.hear(&format!("STATUS Sent ({item})")).await;
        assert_eq!(heard, [format!("* STATUS Sent ({item} {value})")]);
    }
    let known = tabellarius_imap::wire::STATUS_ITEMS;
    assert_eq!(
        every.each_ref().map(|(item, _)| *item),
        known.map(|(item, _)| item)
    );
    let heard = client.hear("STATUS inBox (UNSEEN MESSAGES unseen)").await;
    assert_eq!(heard, ["* STATUS INBOX (UNSEEN 0 MESSAGES 0)"]);
    let missing = client.ask("STATUS sEnt (UNSEEN)").await;
    assert!(missing.starts_with("NO [NONEXISTENT]"), "{missing}");
}

/// The names listed for `command`, each with its line.
async fn listed(client: &mut Client, command: &str) -> Vec<String> {
    let start = if command.starts_with("LSUB") {
        "* LSUB "
    } else {
        "* LIST "
    };
    let heard = client.hear(command).await;
    let lines = heard
        .iter()
        .map(|line| line.strip_prefix(start).unwrap_or(line));
    lines.map(|line| line.replace(" \"/\" ", " ")).collect()
}

#[tokio::test]
async fn a_list_answers_its_patterns_and_its_options() {
    let site = Site::open().await;
    let mut client = site.client().await;
    for name in ["INBOX/Lists", "Work/a/b", "Snoozed", "Work/Snoozed"] {
        client.hear(&format!("CREATE {name}")).await;
    }
    for name in ["Work", "Work/a", "Work/Snoozed", "Sent", "Junk"] {
        client.hear(&format!("UNSUBSCRIBE {name}")).await;
    }
    let none = "\\HasNoChildren";
    let some = "\\HasChildren";
    let is = |attributes: &str, name: &str| format!("({attributes}) {name}");
    let hidden = " (\"CHILDINFO\" (\"SUBSCRIBED\"))";
    let sent = is(&format!("{none} \\Sent"), "Sent");
    let snoozed = is(&format!("{none} \\Snoozed"), "Snoozed");
    for (command, expected) in [
        ("LIST \"\" \"\"", vec![is("\\Noselect", "\"\"")]),
        ("LIST Work \"\"", vec![is("\\Noselect", "\"\"")]),
        ("LIST \"\" sEnt", vec![]),
        ("LIST \"\" Sent", vec![sent.clone()]),
        ("LIST \"\" inbox", vec![is(some, "INBOX")]),
        ("LIST inbox/ %", vec![is(none, "INBOX/Lists")]),
        ("LIST \"\" S%", vec![sent.clone(), snoozed.clone()]),
        // Each once, whatever the patterns that find it.
        (
            "LIST \"\" (S% Sent *nt)",
            vec![sent.clone(), snoozed.clone()],
        ),
        (
            "LIST \"\" Work*",
            vec![
                is(some, "Work"),
                is(none, "Work/Snoozed"),
                is(some, "Work/a"),
                is(none, "Work/a/b"),
            ],
        ),
        (
            "LIST Work/ %",
            vec![is(none, "Work/Snoozed"), is(some, "Work/a")],
        ),
        (
            "LIST \"\" S% RETURN (SUBSCRIBED)",
            vec![
                sent.clone(),
                is(&format!("{none} \\Subscribed \\Snoozed"), "Snoozed"),
            ],
        ),
        (
            "LIST (SUBSCRIBED) \"\" (S* W*)",
            vec![
                is(&format!("{none} \\Subscribed \\Snoozed"), "Snoozed"),
                is(&format!("{none} \\Subscribed"), "Work/a/b"),
            ],
        ),
        ("LIST (SUBSCRIBED) \"\" W%", vec![]),
        (
            "LIST (SUBSCRIBED RECURSIVEMATCH) \"\" (W% INBOX)",
            vec![
                is(&format!("{some} \\Subscribed"), "INBOX") + hidden,
                is(some, "Work") + hidden,
            ],
        ),
        // The one below says enough.
        (
            "LIST (SUBSCRIBED RECURSIVEMATCH) \"\" Work*",
            vec![is(&format!("{none} \\Subscribed"), "Work/a/b")],
        ),
        (
            "LIST (SPECIAL-USE) \"\" (S* W*)",
            vec![sent.clone(), snoozed.clone()],
        ),
        (
            "LIST (REMOTE) \"\" Sent RETURN (CHILDREN SPECIAL-USE STATUS (MESSAGES UIDNEXT))",
            vec![
                sent.clone(),
                "* STATUS Sent (MESSAGES 0 UIDNEXT 1)".to_owned(),
            ],
        ),
        // No status of one that is only above those asked for.
        (
            "LIST (SUBSCRIBED RECURSIVEMATCH) \"\" Work RETURN (STATUS (MESSAGES))",
            vec![is(some, "Work") + hidden],
        ),
        ("LSUB \"\" Snoozed", vec![is("", "Snoozed")]),
        ("LSUB \"\" Sent", vec![]),
        ("LSUB \"\" W%", vec![is("\\Noselect", "Work")]),
        ("LSUB Work/ *", vec![is("", "Work/a/b")]),
    ] {
        assert_eq!(listed(&mut client, command).await, expected, "{command}");
    }
    let every = listed(&mut client, "LIST \"\" *").await;
    let mailboxes = site.mail.store.mailboxes(user()).await.expect("read");
    assert_eq!(every.len(), mailboxes.len());
    assert!(
        !every.iter().any(|line| line.contains("\\All")),
        "{every:?}"
    );
}

#[tokio::test]
async fn a_mailbox_called_nil_has_a_name() {
    let site = Site::open().await;
    let mut client = site.client().await;
    for name in ["NIL", "nil"] {
        client.hear(&format!("CREATE \"{name}\"")).await;
        for (command, expected) in [
            (
                "LIST \"\"",
                format!("* LIST (\\HasNoChildren) \"/\" \"{name}\""),
            ),
            ("LSUB \"\"", format!("* LSUB () \"/\" \"{name}\"")),
            ("GETQUOTAROOT", format!("* QUOTAROOT \"{name}\"")),
        ] {
            let heard = client.hear(&format!("{command} \"{name}\"")).await;
            assert_eq!(heard, [expected]);
        }
        let heard = client.hear(&format!("STATUS \"{name}\" (MESSAGES)")).await;
        assert_eq!(heard, [format!("* STATUS \"{name}\" (MESSAGES 0)")]);
        client.hear(&format!("DELETE \"{name}\"")).await;
    }
}

#[tokio::test]
async fn names_go_both_ways_in_modified_utf7_then_in_utf8_once_enabled() {
    let site = Site::open().await;
    let mut client = site.client().await;
    let name = "Entw\u{fc}rfe & \u{1f4e7}";
    client.hear("CREATE \"Entw&APw-rfe &- &2D3c5w-\"").await;
    site.mail.mailbox(user(), name).await;
    let expected = ["(\\HasNoChildren) \"Entw&APw-rfe &- &2D3c5w-\""];
    assert_eq!(listed(&mut client, "LIST \"\" Entw&APw-*").await, expected);
    let refused = client.ask("LIST \"\" \"Entw\u{fc}*\"").await;
    assert!(refused.starts_with("NO [CANNOT]"), "{refused}");

    assert_eq!(
        client.hear("ENABLE utf8=accept").await,
        ["* ENABLED UTF8=ACCEPT"]
    );
    let literal = format!("{{{}}}\r\n{name}", name.len());
    let expected = [format!("(\\HasNoChildren) {literal}")];
    for pattern in [
        "\"Entw\u{fc}*\"".to_owned(),
        format!("({{{}+}}\r\n{name})", name.len()),
    ] {
        let command = format!("LIST \"\" {pattern}");
        assert_eq!(listed(&mut client, &command).await, expected, "{command}");
    }
    let heard = client.hear(&format!("STATUS \"{name}\" (MESSAGES)")).await;
    assert_eq!(heard, [format!("* STATUS {literal} (MESSAGES 0)")]);
    // It is a name like any other now.
    client.hear("CREATE &APw-").await;
    site.mail.mailbox(user(), "&APw-").await;
}

#[tokio::test]
async fn a_list_that_costs_too_much_is_refused() {
    let site = Site::open().await;
    let long = |at: u32| {
        named(&format!(
            "{at:03}{}",
            "x".repeat(MAILBOX_NAME_MAX_BYTES - 3)
        ))
    };
    let creations = (0..100).map(|at| MailboxOp::create_mailbox(long(at)));
    site.mail.act(user(), creations.collect::<Vec<_>>()).await;
    let mut client = site.client().await;
    let too_long = "x".repeat(IMAP_LIST_PATTERN_MAX_BYTES + 1);
    let too_many = vec!["a"; IMAP_LIST_PATTERNS_MAX + 1].join(" ");
    let costly = "*x".repeat(IMAP_LIST_PATTERN_MAX_BYTES / 4) + "a";
    for command in [
        format!("LIST \"\" {too_long}"),
        format!("LIST {} {}", &too_long[1..], "x"),
        format!("LIST \"\" ({too_many})"),
        format!("LIST \"\" {costly}"),
        format!("LSUB \"\" {costly}"),
        format!("LSUB \"\" {too_long}"),
    ] {
        let answer = client.ask(&command).await;
        assert!(answer.starts_with("NO [LIMIT] "), "{answer}");
        assert_eq!(site.events(), [Event::ListTooCostly]);
    }
    // The one of the story says no more than `*a`.
    let heard = client.hear("LIST \"\" *%*%*%*%*%*%*%*%*a").await;
    assert_eq!(heard, [""; 0]);
}

/// None of them is in the list, and each is looked at for every one above it.
#[tokio::test]
async fn the_mailboxes_looked_at_below_another_one_are_paid_for() {
    let site = Site::open().await;
    let levels: Vec<_> = (0..MAILBOX_LEVELS_MAX).map(|_| "a").collect();
    let chain = |at: usize| format!("{at}/{}", levels[1..].join("/"));
    let looks_of_one = MAILBOX_LEVELS_MAX * (MAILBOX_LEVELS_MAX - 1) / 2;
    let affordable = IMAP_LIST_COST_MAX as usize / IMAP_LIST_BELOW_COST as usize / looks_of_one;
    let mut client = site.client().await;
    let commands = ["LSUB \"\" *", "LIST (SUBSCRIBED RECURSIVEMATCH) \"\" *"];
    // The names cost something too.
    for (chains, is_listed) in [
        (0..affordable / 2, true),
        (affordable / 2..affordable, false),
    ] {
        let creations = chains.map(|at| MailboxOp::create_mailbox(named(&chain(at))));
        site.mail.act(user(), creations.collect::<Vec<_>>()).await;
        let unsubscribed =
            "INSERT OR IGNORE INTO unsubscribed SELECT id FROM mailboxes WHERE role IS NULL";
        let database = DatabaseName::Account(user());
        let store = &site.mail.store;
        store
            .tamper(database, unsubscribed.to_owned())
            .await
            .expect("changed");
        for command in commands {
            let (told, answer) = client.say(command).await;
            assert!(!told.iter().any(|line| line.contains("/a")), "{told:?}");
            if is_listed {
                assert_eq!(answer, "OK Done");
                assert_eq!(site.events(), []);
            } else {
                assert!(answer.starts_with("NO [LIMIT] "), "{answer}");
                assert_eq!(site.events(), [Event::ListTooCostly]);
            }
        }
    }
}

/// An account the store knows nothing of stands for one it cannot read.
#[tokio::test]
async fn a_store_that_cannot_answer_is_never_an_empty_mailbox() {
    let stage = Arc::new(Stage::over(empty_store()));
    let mut client = Client::connect(&stage, USER).await;
    for command in [
        "SELECT INBOX",
        "EXAMINE INBOX",
        "LIST \"\" *",
        "LSUB \"\" *",
        "STATUS INBOX (MESSAGES)",
        "CREATE a",
        "DELETE a",
        "RENAME a b",
        "SUBSCRIBE a",
        "APPEND a {1}",
    ] {
        let answer = client.ask(command).await;
        assert_eq!(answer, "NO [UNAVAILABLE] Try again later", "{command}");
        let events = std::mem::take(&mut *stage.site.events.lock().unwrap());
        assert_eq!(events, [Event::MailUnavailable], "{command}");
    }
    assert_eq!(client.ask("NOOP").await, "OK Done");
}

#[tokio::test]
async fn what_the_selected_mailboxes_hold_is_bounded() {
    let mail = MailStore::open(&[USER]).await;
    let stage = Arc::new(Stage::with_room(mail.kept(), 5));
    let site = Site { mail, stage };
    site.mail.append(user(), "INBOX", &[&[][..]; 3]).await;
    let mut first = site.client().await;
    let mut second = site.client().await;
    first.hear("SELECT INBOX").await;
    let refused = second.ask("SELECT INBOX").await;
    assert!(refused.starts_with("NO [LIMIT] "), "{refused}");
    assert_eq!(site.events(), [Event::TooManySelected]);
    // One session has it once, however often it selects.
    first.hear("SELECT INBOX").await;

    // What arrives past the room is told once there is some.
    site.mail.append(user(), "INBOX", &[&[][..]; 3]).await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let change = (FlagAction::Add, &["$seen"][..], false);
    site.mail.flag(user(), inbox, &[1], change).await;
    let heard = first.hear("NOOP").await;
    assert!(
        !heard.iter().any(|line| line.contains("EXISTS")),
        "{heard:?}"
    );
    assert_eq!(site.events(), [Event::TooManySelected]);
    site.mail
        .act(user(), [MailboxOp::remove_messages(inbox, vec![2])])
        .await;
    let heard = first.hear("NOOP").await;
    assert_eq!(heard.first().map(String::as_str), Some("* 2 EXPUNGE"));
    assert_eq!(heard.last().map(String::as_str), Some("* 5 EXISTS"));
    assert_eq!(site.events(), []);
    // Whoever leaves gives it back.
    first.hear("CLOSE").await;
    second.hear("SELECT INBOX").await;
    second.leave().await;
    first.hear("SELECT INBOX").await;
}

/// More than a client that does not read leaves room for.
async fn create_many(site: &Site) -> usize {
    let name = |at: usize| named(&format!("{at:03}{}", "x".repeat(200)));
    let creations: Vec<_> = (0..200)
        .map(|at| MailboxOp::create_mailbox(name(at)))
        .collect();
    let count = creations.len();
    site.mail.act(user(), creations).await;
    count
}

/// Has a client ask for the list of [`create_many`], and read its first byte.
async fn stall(site: &Site) -> Client {
    let mut client = site.client().await;
    let sent = b"t LIST \"\" *xx\r\n";
    client.stream.write_all(sent).await.expect("sent");
    let first = client.stream.read_u8().await.expect("it began");
    client.unread.push(first);
    client
}

#[tokio::test]
async fn a_client_that_does_not_read_keeps_nobody_from_the_store() {
    let site = Site::open().await;
    let count = create_many(&site).await;
    let mut stalled = Vec::new();
    // Many more than the connections to the database of the account.
    for _ in 0..IMAP_SESSIONS_PER_ACCOUNT_MAX - 1 {
        stalled.push(stall(&site).await);
    }
    let mut other = site.client().await;
    other.hear("CREATE Meanwhile").await;
    other.hear("SELECT Meanwhile").await;
    assert_eq!(other.hear("LIST \"\" *xx").await.len(), count);
    for client in &mut stalled {
        for _ in 0..count {
            let line = client.response().await;
            assert!(line.starts_with("* LIST "), "{line}");
        }
        assert_eq!(client.response().await, "t OK Done");
    }
}

#[tokio::test]
async fn a_command_under_way_is_answered_before_the_end_unless_it_is_cut() {
    for is_cut in [false, true] {
        let site = Site::open().await;
        let count = create_many(&site).await;
        let mut client = stall(&site).await;
        site.stage.goodbye.cancel();
        if is_cut {
            site.stage.cut.cancel();
        }
        let mut heard = std::mem::take(&mut client.unread);
        client.stream.read_to_end(&mut heard).await.expect("read");
        client.session.await.expect("no panic");
        let heard = String::from_utf8(heard).expect("text");
        let is_whole = heard.ends_with("\r\nt OK Done\r\n* BYE The server is stopping\r\n");
        assert_eq!(is_whole, !is_cut, "{heard}");
        assert_eq!(heard.matches("* LIST ").count() == count, !is_cut);
    }
}

#[tokio::test]
async fn a_list_under_way_ends_with_the_sign_in() {
    let site = Site::open().await;
    let count = create_many(&site).await;
    let mut client = stall(&site).await;
    site.stage.accounts.grants.lock().unwrap()[0].cancel();
    let mut heard = std::mem::take(&mut client.unread);
    client.stream.read_to_end(&mut heard).await.expect("read");
    client.session.await.expect("no panic");
    let heard = String::from_utf8(heard).expect("text");
    let goodbye = "\r\n* BYE This sign-in was taken back\r\n";
    assert!(heard.ends_with(goodbye), "{heard}");
    assert!(!heard.contains("t OK"), "{heard}");
    assert!(heard.matches("* LIST ").count() < count);
    assert_eq!(site.events(), [Event::SignedOut]);
}

/// A small seeded generator (SplitMix64).
struct Generator(u64);

impl Generator {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % bound as u64) as usize
    }

    fn some_of(&mut self, choices: &[u32]) -> Vec<u32> {
        let mut picked = choices.to_vec();
        picked.retain(|_| self.below(3) == 0);
        picked
    }
}

/// The variable naming the seed of a run to reproduce, as for the models of
/// the store.
const SEED_VARIABLE: &str = "TABELLARIUS_REPLAY_SEED";

/// What a client that believes all it is told knows of the Mailbox.
#[derive(Default)]
struct Known {
    /// The UID of each message, once told, and its flags.
    messages: Vec<Option<(u32, Vec<String>)>>,
}

impl Known {
    /// What it makes of its own `STORE` of the messages `first` to `last`,
    /// whose answer it asked not to have.
    fn change(&mut self, (first, last): (usize, usize), sign: &str, flag: &str) {
        let places = first.min(last) - 1..first.max(last);
        for (_, flags) in self.messages[places].iter_mut().flatten() {
            match sign {
                "" => flags.clear(),
                _ => flags.retain(|known| known != flag),
            }
            if sign != "-" {
                flags.push(flag.to_owned());
                flags.sort();
            }
        }
    }

    fn learn(&mut self, line: &str) {
        let line = format!("{line}\r\n");
        let (_, response) = ResponseCodec::new().decode(line.as_bytes()).expect("read");
        let Response::Data(data) = response else {
            return;
        };
        match data {
            Data::Exists(count) => {
                let count = count as usize;
                assert!(count >= self.messages.len(), "fewer without a removal");
                self.messages.resize(count, None);
            }
            Data::Expunge(number) => {
                let place = number.get() as usize - 1;
                assert!(place < self.messages.len(), "{line}");
                self.messages.remove(place);
            }
            Data::Fetch { seq, items } => {
                let (mut uid, mut flags) = (None, Vec::new());
                for item in items.as_ref() {
                    match item {
                        MessageDataItem::Uid(told) => uid = Some(told.get()),
                        MessageDataItem::Flags(told) => {
                            flags = told
                                .iter()
                                .map(|flag| match flag {
                                    FlagFetch::Flag(flag) => flag.to_string(),
                                    FlagFetch::Recent => panic!("none is recent"),
                                })
                                .collect();
                        }
                        MessageDataItem::BodyExt { .. } => {}
                        other => panic!("{other:?}"),
                    }
                }
                let stored = flags.iter().map(|flag| {
                    let flag = flag.to_ascii_lowercase();
                    match flag.strip_prefix('\\') {
                        Some(system) if system != "deleted" => format!("${system}"),
                        _ => flag,
                    }
                });
                let mut flags: Vec<_> = stored.collect();
                flags.sort();
                let uid = uid.expect("told with its UID");
                let place = seq.get() as usize - 1;
                let known = &mut self.messages[place];
                if let Some((known, _)) = known {
                    assert_eq!(*known, uid, "a number stands for another message");
                }
                *known = Some((uid, flags));
            }
            _ => {}
        }
    }
}

/// Several clients watch two Mailboxes while messages come, change, move and
/// go: whatever each was told, and when, it ends with what the store has.
#[tokio::test]
async fn every_client_ends_with_the_state_of_the_store() {
    let seed = std::env::var(SEED_VARIABLE).map_or_else(
        |_| RandomState::new().hash_one(SEED_VARIABLE),
        |seed| seed.parse().expect("a seed"),
    );
    println!("the seed of this run: {SEED_VARIABLE}={seed}");
    let mut random = Generator(seed);
    let site = Site::open().await;
    let mut boxes = Vec::new();
    for name in ["INBOX", "Archive"] {
        site.mail.append(user(), name, &[&["$seen"], &[]]).await;
        boxes.push((name, site.mail.mailbox(user(), name).await));
    }
    let mut clients = Vec::new();
    for at in 0..5 {
        clients.push((site.client().await, at % 2, Known::default()));
    }
    for (client, at, known) in &mut clients {
        for line in client.hear(&format!("SELECT {}", boxes[*at].0)).await {
            known.learn(&line);
        }
    }
    const KEYWORDS: [&str; 5] = ["$seen", "$flagged", "$answered", "work", "$forwarded"];
    for _ in 0..400 {
        let at = random.below(2);
        let (name, mailbox) = boxes[at];
        let members = site.mail.flags(user(), mailbox).await;
        let uids: Vec<u32> = members.iter().map(|(uid, _)| *uid).collect();
        let picked = random.some_of(&uids);
        match random.below(14) {
            0..3 => {
                let count = 1 + random.below(4);
                let keywords = [KEYWORDS[random.below(KEYWORDS.len())]];
                site.mail
                    .append(user(), name, &vec![&keywords[..]; count])
                    .await;
            }
            3..6 if !picked.is_empty() => {
                let action = [FlagAction::Add, FlagAction::Remove, FlagAction::Replace];
                let keywords = [KEYWORDS[random.below(KEYWORDS.len())]];
                let change = (action[random.below(3)], &keywords[..], random.below(2) == 0);
                site.mail.flag(user(), mailbox, &picked, change).await;
            }
            6 if !picked.is_empty() => {
                let op = MailboxOp::remove_messages(mailbox, picked);
                site.mail.act(user(), [op]).await;
            }
            7 if !picked.is_empty() => {
                let to = boxes[1 - at].1;
                let op = if random.below(2) == 0 {
                    MailboxOp::move_messages(mailbox, to, picked)
                } else {
                    MailboxOp::copy_messages(mailbox, to, picked)
                };
                site.mail.act(user(), [op]).await;
            }
            8 => {
                // What it reads goes to what it knows, and by number no
                // removal comes between.
                let which = random.below(clients.len());
                let (client, _, known) = &mut clients[which];
                let count = known.messages.len();
                if count == 0 {
                    continue;
                }
                let (first, last) = (1 + random.below(count), 1 + random.below(count));
                let is_by_uid = random.below(2) == 0;
                let form = if is_by_uid { "UID FETCH" } else { "FETCH" };
                let body = ["", " BODY.PEEK[]", " BODY[TEXT]"][random.below(3)];
                let command = format!("{form} {first}:{last} (UID FLAGS{body})");
                let (told, answer) = client.say(&command).await;
                let is_done = answer == "OK Done";
                let is_gone = answer.starts_with("NO [EXPUNGEISSUED] ");
                assert!(is_done || is_gone && !is_by_uid, "{command}: {answer}");
                for line in told {
                    assert!(is_by_uid || !line.ends_with(" EXPUNGE"), "{line}");
                    known.learn(&line);
                }
            }
            9..13 => {
                // What it changes itself, by number.
                let which = random.below(clients.len());
                let (client, at, known) = &mut clients[which];
                let count = known.messages.len();
                if count == 0 {
                    continue;
                }
                let range = (1 + random.below(count), 1 + random.below(count));
                let numbers = format!("{}:{}", range.0, range.1);
                let sign = ["", "+", "-"][random.below(3)];
                let (flag, stored) = [
                    ("\\Seen", "$seen"),
                    ("work", "work"),
                    ("\\Deleted", "\\deleted"),
                ][random.below(3)];
                let other = boxes[1 - *at].0;
                let is_silent = random.below(2) == 0;
                let silent = if is_silent { ".SILENT" } else { "" };
                let store = format!("STORE {numbers} {sign}FLAGS{silent} ({flag})");
                let what = random.below(6);
                let command = match what {
                    0 => "EXPUNGE".to_owned(),
                    1 => format!("MOVE {numbers} {other}"),
                    2 => format!("COPY {numbers} {other}"),
                    _ => store,
                };
                let (told, answer) = client.say(&command).await;
                let is_gone = answer.starts_with("NO [EXPUNGEISSUED] ");
                assert!(answer.starts_with("OK ") || is_gone, "{command}: {answer}");
                for line in told {
                    assert!(what < 3 || !line.ends_with(" EXPUNGE"), "{line}");
                    known.learn(&line);
                }
                if what > 2 && is_silent {
                    known.change(range, sign, stored);
                }
                // It knows the truth of what it was told of.
                for line in client.hear("NOOP").await {
                    known.learn(&line);
                }
                let stored = site.mail.flags(user(), boxes[*at].1).await;
                assert_eq!(known.messages.len(), stored.len(), "{command}");
                for (known, stored) in known.messages.iter().zip(&stored) {
                    assert!(
                        known.as_ref().is_none_or(|known| known == stored),
                        "{command}: {known:?} {stored:?}"
                    );
                }
            }
            _ => {
                let commands = ["NOOP", "CHECK", "CAPABILITY", "LIST \"\" *", "NAMESPACE"];
                let which = random.below(clients.len());
                let (client, _, known) = &mut clients[which];
                let command = commands[random.below(commands.len())];
                for line in client.hear(command).await {
                    known.learn(&line);
                }
            }
        }
    }
    // Every flag changes, so that each number is told with its UID.
    for (_, mailbox) in &boxes {
        let members = site.mail.flags(user(), *mailbox).await;
        let uids: Vec<u32> = members.iter().map(|(uid, _)| *uid).collect();
        // What came last has its number first.
        for (client, at, known) in &mut clients {
            if boxes[*at].1 == *mailbox {
                for line in client.hear("NOOP").await {
                    known.learn(&line);
                }
            }
        }
        for action in [FlagAction::Add, FlagAction::Remove] {
            let change = (action, &["last"][..], false);
            site.mail.flag(user(), *mailbox, &uids, change).await;
        }
    }
    for (client, at, known) in &mut clients {
        for line in client.hear("NOOP").await {
            known.learn(&line);
        }
        let expected = site.mail.flags(user(), boxes[*at].1).await;
        let expected: Vec<_> = expected.into_iter().map(Some).collect();
        assert_eq!(known.messages, expected);
    }
    assert_eq!(site.events(), []);
}

/// Every session of an account may have its largest Mailbox selected.
#[tokio::test]
async fn as_many_sessions_as_an_account_may_have_select_a_mailbox() {
    let site = Site::open().await;
    site.mail.append(user(), "INBOX", &[&[][..]; 3]).await;
    let mut clients = Vec::new();
    for _ in 0..IMAP_SESSIONS_PER_ACCOUNT_MAX {
        let mut client = site.client().await;
        client.hear("SELECT INBOX").await;
        clients.push(client);
    }
    assert_eq!(site.events(), []);
}
