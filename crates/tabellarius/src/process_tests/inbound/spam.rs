//! What the shipped binary shows of its spam filter.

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
        "    layer          authentication",
        "    sender         x-tls none smtp.version=plaintext",
        "    sender         arc none",
        "    sender         dkim none",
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
