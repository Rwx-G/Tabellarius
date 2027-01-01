//! Headers of messages to send, made to have two readers see two messages.

#![forbid(unsafe_code)]

#[path = "support/choice.rs"]
mod choice;
#[path = "support/outgoing.rs"]
mod outgoing;

use choice::{Choice, replaced};
use outgoing::{HEADERS, check};

const ROUNDS: usize = 20_000;

const PIECES: &[&[u8]] = &[
    b"From: a@example.org\r\n",
    b"From:",
    b"from",
    b"Bcc: b@example.org\r\n",
    b"Resent-Bcc:",
    b"Received: from app ([192.0.2.1])\r\n",
    b"Date:",
    b"Message-ID: <x>\r\n",
    b"Subject: a\r\n",
    b"a@example.org",
    b"<b@example.org>",
    b"Authentication-Results: mail.example.org; spf=pass\r\n",
    b" b@example.org ",
    b">",
    b")",
    b",",
    b";",
    b":",
    b"\"",
    b"(",
    b"\\",
    b"\r\n",
    b"\r\n ",
    b"\r",
    b"\n",
    b"\t",
    b" ",
    b"\0",
    b"\x0c",
    b"\xff",
    b"=?utf-8?q?",
];

#[test]
fn every_reader_finds_the_sender_that_was_checked() {
    let mut choice = Choice(0x0005_0003);
    let (mut sent, mut refused) = (0, 0);
    let mut count = |header: &[u8]| match check(header) {
        Ok(()) => sent += 1,
        Err(_) => refused += 1,
    };
    for (_, header) in HEADERS {
        count(header.as_bytes());
        for piece in PIECES {
            count(&replaced(header.as_bytes(), b"\r\n", piece));
            for at in 0..=header.len() {
                count(&[&header.as_bytes()[..at], piece, &header.as_bytes()[at..]].concat());
            }
        }
    }
    for _ in 0..ROUNDS {
        count(&choice.row(PIECES, 12));
        let more = choice.row(PIECES, 4);
        count(&[&b"From: a@example.org\r\n"[..], &more].concat());
    }
    assert!(sent > 0 && refused > 0, "{sent} sent, {refused} refused");
}
