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
    send(at, 1);
    let by_id = [
        "--message-id",
        "<1@mail.example.net>",
        "--reason",
        "a ticket",
    ];
    let explain = |message: &[&str]| {
        let command = [&["spam", "explain", USER], message].concat();
        site.administer(&command)
    };
    let explained = explain(&by_id);
    for line in [
        "    in             Inbox, UID 1",
        "    decision       inbox",
        "    junk from      6.00",
        "    refused from   15.00",
        "    author         not-known",
        "    layer          authentication",
        "    sender         x-tls none smtp.version=plaintext",
        "    sender         arc none",
        "    sender         dkim none",
        "    layer          pictures",
    ] {
        assert!(explained.lines().any(|shown| shown == line), "{explained}");
    }
    assert_eq!(explain(&["--mailbox", "INBOX", "--uid", "1"]), explained);

    // The threshold holds for the next message, and the verdict of the first
    // one stays as it was.
    site.administer(&["config", "set", "spam.junk_threshold", "9"]);
    send(at, 2);
    let second = explain(&["--mailbox", "INBOX", "--uid", "2"]);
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
fn base64(bytes: &[u8]) -> String {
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
