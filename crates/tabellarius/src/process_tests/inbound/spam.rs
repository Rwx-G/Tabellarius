//! What the shipped binary shows of its spam filter.

use tabellarius_types::limits::IMAGES_PER_MESSAGE_MAX;

use super::super::sandbox::children_of;
use super::*;

/// Sends message `number` to [`USER`], and has it stored.
fn send(to: SocketAddr, number: u64) {
    let mut peer = Peer::connect(to).expect("connected");
    let reply = peer.send(USER, &text_of(number, 100)).expect("told");
    assert!(reply.starts_with("250 "), "{reply}");
}

#[test]
fn a_message_is_explained_and_an_empty_rejection_log_says_so() {
    let site = Site::new();
    let (at, _) = prepare(&site);
    let mut server = site.serve();
    server.wait_ready();
    let explain = |message: &[&str]| {
        let command = [&["spam", "explain", USER], message].concat();
        site.administer(&command)
    };
    // On a busy machine a layer is late now and then, and the verdict says so.
    let mut number = 0;
    let (id, explained) = loop {
        number += 1;
        send(at, number);
        let id = format!("<{number}@mail.example.net>");
        let explained = explain(&["--message-id", &id, "--reason", "a ticket"]);
        if !explained.contains(", not evaluated: late") || number == 10 {
            break (id, explained);
        }
    };
    let by_id = ["--message-id", &id, "--reason", "a ticket"];
    let uid = number.to_string();
    let place = format!("    in             Inbox, UID {uid}");
    for line in [
        &*place,
        "    decision       inbox",
        "    junk from      6.00",
        "    refused from   15.00",
        "    author         not-known",
        "    layer          authentication",
        "    layer          files",
        "    layer          texts",
        "    sender         x-tls none smtp.version=plaintext",
        "    sender         arc none",
        "    sender         dkim none",
        "    layer          pictures",
        "    layer          statistics",
    ] {
        assert!(explained.lines().any(|shown| shown == line), "{explained}");
    }
    assert_eq!(explain(&["--mailbox", "INBOX", "--uid", &uid]), explained);

    // The threshold holds for the next message, and the verdict of the first
    // one stays as it was.
    site.administer(&["config", "set", "spam.junk_threshold", "9"]);
    site.administer(&["config", "set", "spam.server_statistics", "false"]);
    send(at, number + 1);
    let uid = (number + 1).to_string();
    let second = explain(&["--mailbox", "INBOX", "--uid", &uid]);
    assert!(second.contains("    junk from      9.00\n"), "{second}");
    assert_eq!(explain(&by_id), explained);

    let nothing = "no refusal by the spam filter is in the log\n";
    let since = [
        "spam",
        "rejections",
        "--since",
        "2026-12-06",
        "--reason",
        "score-too-high",
    ];
    for asked in [&since[..2], &since] {
        assert_eq!(site.administer(asked), nothing);
    }
    server.stop();
}

/// The digits of base64 of `bytes`, on one line for each 57 of them.
pub(super) fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for line in bytes.chunks(57) {
        for group in line.chunks(3) {
            let at = |place: usize| u32::from(group.get(place).copied().unwrap_or(0));
            let bits = at(0) << 16 | at(1) << 8 | at(2);
            for place in 0..4 {
                let digit = char::from(DIGITS[(bits >> (18 - 6 * place) & 63) as usize]);
                text.push(if place <= group.len() { digit } else { '=' });
            }
        }
        text.push_str("\r\n");
    }
    text
}

/// Given a message with pictures, then a child of the shipped binary has them
/// and is gone soon after, and the message is in the Inbox.
#[test]
fn the_pictures_of_a_message_are_looked_at_by_a_child_that_ends() {
    let picture = include_bytes!("../../../../sandbox/tests/pictures/progressive.jpg");
    let site = Site::new();
    let (at, _) = prepare(&site);
    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("the pictures of messages are looked at in a confined process");
    let pid = server.pid();
    wait_until("the check is over", || children_of(pid) == 0);

    let part = format!(
        "--b\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64(picture)
    );
    let mail = format!(
        "Message-ID: <1@mail.example.net>\r\nFrom: <{SENDER}>\r\nSubject: Pictures\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n",
        part.repeat(IMAGES_PER_MESSAGE_MAX)
    );
    let sending = std::thread::spawn(move || {
        let mut peer = Peer::connect(at).expect("connected");
        peer.send(USER, &mail).expect("told")
    });
    wait_until("a child has the pictures", || children_of(pid) == 1);
    let reply = sending.join().expect("sent");
    assert!(reply.starts_with("250 "), "{reply}");
    wait_until("the child is gone", || children_of(pid) == 0);
    let command = [
        "spam",
        "explain",
        USER,
        "--message-id",
        "<1@mail.example.net>",
    ];
    let explained = site.administer(&command);
    for line in ["    layer          pictures", "    decision       inbox"] {
        assert!(explained.lines().any(|shown| shown == line), "{explained}");
    }
    assert!(!explained.contains("pictures:"), "{explained}");
    server.stop();
}

/// Message `number`, with a file named `name`.
pub(super) fn with_file(number: u64, name: &str, content: &str) -> String {
    format!(
        "Message-ID: <{number}@mail.example.net>\r\nFrom: <{SENDER}>\r\nSubject: A file\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\n\r\nHere it is.\r\n--b\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n{content}\r\n--b--\r\n"
    )
}

/// Each setting holds for the next message, and for what it is about.
#[test]
fn the_operator_says_what_is_done_with_programs_and_macros() {
    let site = Site::new();
    let (at, _) = prepare(&site);
    let mut server = site.serve();
    server.wait_ready();
    let send = |number, name: &str| {
        let mut peer = Peer::connect(at).expect("connected");
        let text = with_file(number, name, "Some text");
        peer.send(USER, &text).expect("told")
    };
    for (number, name, setting) in [(1, "setup.exe", "programs"), (2, "sheet.xlsm", "macros")] {
        assert!(send(number, name).starts_with("550 5.7.1 "));
        let key = format!("spam.{setting}");
        site.administer_refused(&["config", "set", &key, "allow"]);
        site.administer(&["config", "set", &key, "score"]);
        assert!(send(number, name).starts_with("250 "));
        let id = format!("<{number}@mail.example.net>");
        let explained = site.administer(&["spam", "explain", USER, "--message-id", &id]);
        for line in ["    score          8.00", "    decision       junk"] {
            assert!(explained.lines().any(|shown| shown == line), "{explained}");
        }
        site.administer(&["config", "set", &key, "refuse"]);
        assert!(send(number, name).starts_with("550 5.7.1 "));
    }
    server.stop();
}

/// What `explain` shows is what the list takes.
#[test]
fn a_text_put_on_the_list_is_known_in_another_message() {
    let site = Site::new();
    let (at, _) = prepare(&site);
    let mut server = site.serve();
    server.wait_ready();
    let send = |number: u64, name: &str| {
        let reasons = (0..20).map(|day| format!("Reason {day} to buy a lamp on this winter day. "));
        let text = format!(
            "Message-ID: <{number}@mail.example.net>\r\nFrom: <{SENDER}>\r\nSubject: Lamps\r\n\r\n\
             Dear {name}, only {number}.99 today!\r\n{}\r\n",
            reasons.collect::<String>()
        );
        let mut peer = Peer::connect(at).expect("connected");
        let reply = peer.send(USER, &text).expect("told");
        assert!(reply.starts_with("250 "), "{reply}");
        let id = format!("<{number}@mail.example.net>");
        site.administer(&["spam", "explain", USER, "--message-id", &id])
    };
    let first = send(1, "Alice");
    assert!(!first.contains("listed-text"), "{first}");
    let hash = first
        .lines()
        .find_map(|line| line.strip_prefix("    text           "));
    let hash = hash.expect("the hash of the text");
    let texts = |command: &[&str]| site.administer(&[&["spam", "texts"], command].concat());
    assert_eq!(texts(&["list"]), "no text is on the list\n");
    assert_eq!(texts(&["add", hash]), format!("{hash} is on the list\n"));
    assert!(texts(&["list"]).starts_with(&format!("{hash}  added ")));
    let second = send(2, "Bob");
    let found = "    signal       3.00  texts: listed-text (";
    assert!(second.contains(found), "{second}");
    let removed = texts(&["remove", hash, "--reason", "a test"]);
    assert_eq!(removed, format!("{hash} is off the list\n"));
    site.administer_refused(&["spam", "texts", "remove", hash]);
    let third = send(3, "Charlotte");
    assert!(!third.contains("listed-text"), "{third}");
    server.stop();
}
