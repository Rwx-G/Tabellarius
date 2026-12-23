//! A session reads the same whatever the way it is cut into reads, and as a
//! strict reader reads it whole.
//!
//! Author: Romain G.

#![forbid(unsafe_code)]

mod strict_reader;

use smtp_proto_tab::{Error, Forwarded, ForwardedClient, Request};
use strict_reader::{Event, Limits, assert_read_strictly, divide};

const LIMITS: Limits = Limits {
    command_line: 64,
    text_line: 24,
};

/// How many sessions are drawn, each cut in several ways.
const DRAWN_SESSIONS: u64 = 20_000;
const DIVISIONS: u16 = 4;

/// What the drawn sessions are made of: commands, line ends and those that
/// are not one, and text at the longest length.
const PIECES: &[&[u8]] = &[
    b"\r\n",
    b"\r\n",
    b"\r\n",
    b"\r",
    b"\n",
    b"\0",
    b".",
    b".",
    b" ",
    b"a",
    b"\r\n.\r\n",
    b"\r\n.\r\n",
    b"NOOP",
    b"DATA\r\n",
    b"DATA\r\n",
    b"BDAT 0\r\n",
    b"BDAT 1\r\n",
    b"BDAT 7\r\n",
    b"BDAT 30\r\n",
    b"BDAT 5 LAST\r\n",
    b"BDAT 18446744073709551616\r\n",
    b"MAIL FROM:<a@example.com>\r\n",
    b"RCPT TO:<\"a b\"@example.com>\r\n",
    b"RCPT TO:<@a,@b:\"a>b\"@example.com>  \t\r\n",
    b"XCLIENT ADDR=IPV6:2001:db8::1 HELO=a+2Bb\r\n",
    b"XFORWARD ADDR=192.0.2.1 HELO=",
    b"XFORWARD NAME=a=b HELO=a+0Db\r\n",
    b"aaaaaaaaaaaaaaaaaaaaa",
    b"aaaaaaaaaaaaaaaaaaaaaa",
    b"aaaaaaaaaaaaaaaaaaaaaaa",
    b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
];

fn assert_strict_in_every_division(stream: &[u8]) -> Vec<Event> {
    for at in 0..=stream.len() {
        let (first, second) = stream.split_at(at);
        assert_read_strictly(LIMITS, stream, &[first, second]);
    }
    assert_read_strictly(LIMITS, stream, &divide(stream, 0))
}

#[test]
fn a_pipelined_session_reads_the_same_in_every_division() {
    let events = assert_strict_in_every_division(
        b"EHLO mail.example.com\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\n\
          DATA\r\n..a\r\n.\r\nBDAT 3\r\na\r\nBDAT 2 LAST\r\nb\nX\r\nQUIT\r\nNOOP\nQUIT\r\nQUIT\r\n",
    );
    assert_eq!(
        events[3..],
        [
            Event::Command(Request::Data),
            Event::Text(Ok(()), b".a\r\n".to_vec()),
            Event::Command(Request::Bdat {
                chunk_size: 3,
                is_last: false
            }),
            Event::Text(Ok(()), b"a\r\n".to_vec()),
            Event::Command(Request::Bdat {
                chunk_size: 2,
                is_last: true
            }),
            Event::Text(Err(Error::InvalidFraming), b"a\r\nb".to_vec()),
            Event::Refused(Error::UnknownCommand),
            Event::Command(Request::Quit),
            // Whoever reads on may run what the client did not send.
            Event::Refused(Error::InvalidFraming),
        ]
    );
}

/// The bytes of its chunk would be the next commands.
#[test]
fn nothing_is_read_after_a_refused_bdat() {
    let too_long = format!("BDAT 29 {}", "a".repeat(LIMITS.command_line));
    for line in [
        b"BDAT 29 LAST x".as_slice(),
        b"BDAT\t29",
        b"\t BDAT 29",
        b"bdat 29 \xe9",
        b"BDATA 29",
        too_long.as_bytes(),
    ] {
        let stream = [line, b"\r\nMAIL FROM:<a@example.com>\r\n\r\n"].concat();
        assert_eq!(
            assert_strict_in_every_division(&stream),
            [Event::Refused(Error::InvalidChunk)]
        );
    }
}

/// A line too long or badly encoded costs its sender that line alone.
#[test]
fn a_refused_recipient_leaves_the_others_theirs() {
    let too_long = format!("RCPT TO:<{}@example.com>", "a".repeat(LIMITS.command_line));
    for (line, refusal) in [
        (too_long.as_bytes(), Error::LineTooLong),
        (b"RCPT TO:<\xe9@example.com>", Error::InvalidCharacter),
        (b"RCPT TO:<a>", Error::InvalidRecipientAddress),
    ] {
        let stream = [line, b"\r\nRCPT TO:<b@example.com>\r\n"].concat();
        let events = assert_strict_in_every_division(&stream);
        assert_eq!(events[0], Event::Refused(refusal));
        assert!(matches!(events[1], Event::Command(Request::Rcpt { .. })));
    }
}

/// As Postfix sends them for each message of a connection, one with a `HELO`
/// name that cannot be used, and two that are refused, which leave the next
/// ones as they are.
#[test]
fn the_clients_a_relay_speaks_for_are_read_the_same_in_every_division() {
    let events = assert_strict_in_every_division(
        b"XCLIENT ADDR=IPV6:2001:db8::1\r\nXFORWARD NAME=a.example ADDR=192.0.2.1 PORT=52100\r\n\
          XFORWARD PROTO=ESMTP HELO=a+2Bb IDENT=3CF6B2AAE8 SOURCE=REMOTE\r\n\
          XFORWARD ADDR=192.0.2.1 HELO=a+0Db\r\nXFORWARD ADDR=192.0.2.1 HELO=a+0\r\nXCLIENT\r\nRSET\r\n",
    );
    let address = |address: &str| Forwarded::Known(address.parse().expect("an address"));
    let given = |address, helo| Ok(ForwardedClient { address, helo });
    let refused = |param| Err(Error::InvalidParameter { param });
    let syntax = "XCLIENT attribute=value [attribute=value]";
    assert_eq!(
        events,
        [
            Request::Xclient {
                client: given(address("2001:db8::1"), Forwarded::NotGiven)
            },
            Request::Xforward {
                client: given(address("192.0.2.1"), Forwarded::NotGiven)
            },
            Request::Xforward {
                client: given(Forwarded::NotGiven, Forwarded::Known("a+b".to_owned()))
            },
            Request::Xforward {
                client: given(address("192.0.2.1"), Forwarded::Unavailable)
            },
            Request::Xforward {
                client: refused("HELO")
            },
            Request::Xclient {
                client: Err(Error::SyntaxError { syntax })
            },
            Request::Rset,
        ]
        .map(Event::Command)
    );
}

#[test]
fn a_message_given_up_leaves_nothing_to_the_next() {
    for between in ["RSET", "EHLO a.example", "HELO a.example", "MAIL FROM:<>"] {
        let stream = format!("BDAT 4\r\na\nb\r{between}\r\nBDAT 3 LAST\r\nc\r\n");
        let events = assert_strict_in_every_division(stream.as_bytes());
        assert_eq!(
            events.last(),
            Some(&Event::Text(Ok(()), b"c\r\n".to_vec())),
            "{between}"
        );
    }
}

/// The commands a server that takes a false end of data would run.
#[test]
fn a_smuggled_command_stays_data() {
    for false_end in [
        "\n.\n",
        "\n.\r",
        "\r.\n",
        "\r.\r",
        "\n.\r\n",
        "\r.\r\n",
        "\r\n.\n",
        "\r\n.\r",
        "\r\r\n.\r\n",
    ] {
        let stream = format!("DATA\r\na{false_end}MAIL FROM:<>\r\n.\r\nQUIT\r\n");
        let events = assert_strict_in_every_division(stream.as_bytes());
        assert!(
            matches!(
                events[..],
                [
                    Event::Command(Request::Data),
                    Event::Text(Err(Error::InvalidFraming), _),
                    Event::Command(Request::Quit),
                ]
            ),
            "{false_end:?} gives {events:?}"
        );
    }
}

#[test]
fn drawn_sessions_read_the_same_in_any_division() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut draw = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state >> 33).expect("31 bits") % below
    };
    let (mut whole, mut refused) = (0, 0);
    for _ in 0..DRAWN_SESSIONS {
        let stream: Vec<u8> = (0..1 + draw(24))
            .flat_map(|_| PIECES[draw(PIECES.len())])
            .copied()
            .collect();
        for seed in 0..DIVISIONS {
            let events = assert_read_strictly(LIMITS, &stream, &divide(&stream, seed));
            for event in events {
                match event {
                    Event::Text(Ok(()), text) if !text.is_empty() => whole += 1,
                    Event::Text(Err(_), _) => refused += 1,
                    _ => {}
                }
            }
        }
    }
    assert!(
        whole > 1000 && refused > 1000,
        "the sessions hold messages of both kinds: {whole} whole, {refused} refused"
    );
}
