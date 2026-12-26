//! `XCLIENT` and `XFORWARD`: whom a Trusted relay speaks for, and nobody
//! else.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scratch::Scratch;
use support::{Heard, PEER, RELAY, Stage, timed};
use tabellarius_smtp::{Event, Outcome};
use tabellarius_spam::ClientCheck;
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::limits::{
    SMTP_COMMAND_TIMEOUT, SMTP_EXCESS_BYTES_MAX, SMTP_GUESSES_MAX, SMTP_IDLE_COMMANDS_MAX,
    SMTP_MESSAGE_SIZE_MAX_BYTES, SMTP_RECIPIENTS_REFUSED_MAX, SMTP_SESSION_TIMEOUT,
};
use tabellarius_types::peer::{Peer, SendingClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELLO: &str = "EHLO relay.example.net\r\n";
const MESSAGE: &str = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n";
const STORED: &str = "250 2.0.0";
const CLIENT: &str = "198.51.100.7";

async fn relay_says(stage: &Stage, stream: &str) -> Heard {
    stage.hear_from(RELAY, &[stream.as_bytes()], false).await
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// The address and the name of the client each message stored came from, both
/// as far as they are known.
fn clients(heard: &Heard) -> Vec<(Option<IpAddr>, Option<&str>)> {
    let peers = heard.delivered.iter().map(|message| &message.envelope.peer);
    peers
        .map(|peer| {
            assert_eq!(peer.address(), RELAY);
            match peer.sending_client() {
                SendingClient::Direct(_) => panic!("the relay is no sender"),
                SendingClient::Relayed { address, helo } => (Some(address), helo),
                SendingClient::Unknown { helo } => (None, helo),
            }
        })
        .collect()
}

#[tokio::test]
async fn both_commands_are_offered_to_a_relay_alone() {
    let scratch = Scratch::open("relay-offer").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let offered = |heard: &Heard| -> Vec<String> {
        let lines = heard.lines.iter().map(|line| line[4..].to_owned());
        lines.filter(|line| line.starts_with('X')).collect()
    };
    let heard = relay_says(&stage, HELLO).await;
    let expected = [
        "XCLIENT NAME ADDR PORT PROTO HELO",
        "XFORWARD NAME ADDR PORT PROTO HELO IDENT SOURCE",
    ];
    let mut lines = offered(&heard);
    lines.sort_unstable();
    assert_eq!(lines, expected);
    assert_eq!(offered(&stage.say(HELLO).await), Vec::<String>::new());
    // `HELO` offers nothing to anybody.
    let heard = relay_says(&stage, "HELO relay.example.net\r\n").await;
    assert_eq!(heard.lines.len(), 2);
}

#[tokio::test]
async fn xclient_starts_the_session_afresh_for_another_client() {
    let scratch = Scratch::open("xclient").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for (said, client) in [
        (
            "ADDR=198.51.100.7 HELO=client.example",
            (Some(CLIENT), Some("client.example")),
        ),
        ("addr=198.51.100.7", (Some(CLIENT), None)),
        ("HELO=client.example", (None, Some("client.example"))),
        ("ADDR=IPV6:2001:db8::7", (Some("2001:db8::7"), None)),
        (
            "ADDR=[UNAVAILABLE] HELO=[UNAVAILABLE] NAME=[TEMPUNAVAIL]",
            (None, None),
        ),
        // An address no client has.
        ("ADDR=127.0.0.1", (None, None)),
        // With all that XCLIENT_README of Postfix has a proxy say.
        (
            "NAME=client.example ADDR=198.51.100.7 PORT=36564 PROTO=ESMTP HELO=client.example",
            (Some(CLIENT), Some("client.example")),
        ),
    ] {
        let heard = relay_says(
            &stage,
            &format!("{HELLO}XCLIENT {said}\r\nMAIL FROM:<>\r\n{HELLO}{MESSAGE}{MESSAGE}"),
        )
        .await;
        let codes = heard.codes();
        assert_eq!(codes[2..5], ["220", "503 5.5.1", "250"], "{said}");
        let greeting = &heard.lines[0];
        assert_eq!(
            heard.lines.iter().filter(|line| *line == greeting).count(),
            2
        );
        // Until the next one: for each message.
        let client = (client.0.map(address), client.1);
        assert_eq!(clients(&heard), [client, client], "{said}");
        // Never the relay, whose own address says nothing of the sender.
        let checked = std::mem::take(&mut *stage.site.checked.lock().unwrap());
        let checked: Vec<_> = checked
            .iter()
            .map(|(checked, _)| (checked.address, checked.helo.as_deref()))
            .collect();
        assert_eq!(checked, [client, client], "{said}");
        assert_eq!(heard.events, [Event::MessageStored; 2]);
    }

    // The next one says all there is to know, before `EHLO` too.
    let heard = relay_says(
        &stage,
        &format!(
            "XCLIENT HELO=client.example\r\n{HELLO}{MESSAGE}\
             XCLIENT ADDR=198.51.100.7\r\n{HELLO}{MESSAGE}"
        ),
    )
    .await;
    let expected = [
        (None, Some("client.example")),
        (Some(address(CLIENT)), None),
    ];
    assert_eq!(clients(&heard), expected);

    // A relay that says nothing.
    let heard = relay_says(&stage, &format!("{HELLO}{MESSAGE}")).await;
    assert_eq!(clients(&heard), [(None, None)]);
}

/// The lines Postfix writes before each message.
/// What is known of one client is said of no other one that a relay names, and
/// stands for that client.
#[tokio::test]
async fn each_client_of_xclient_has_a_check_of_its_own() {
    let scratch = Scratch::open("relay-checks").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let list = Service::named("spamhaus-zen").expect("in the catalog");
    stage.check_clients_with(|| ClientCheck::scripted(list, false, Duration::ZERO, false));
    let checks: Arc<Mutex<Vec<Option<ClientCheck>>>> = Arc::default();
    let told = Arc::clone(&checks);
    stage.answer_with(move |message| {
        let check = message.session.client_check.clone();
        told.lock().unwrap().push(check);
        Outcome::Stored
    });
    let of = |address: &str| format!("XCLIENT ADDR={address}\r\n{HELLO}{MESSAGE}{MESSAGE}");
    let (first, second) = (of(CLIENT), of("198.51.100.8"));
    let heard = relay_says(&stage, &format!("{HELLO}{first}{second}{second}{first}")).await;
    assert_eq!(heard.delivered.len(), 8);
    let asked = std::mem::take(&mut *stage.site.looked_up.lock().unwrap());
    let asked = asked.iter().map(|peer| match peer.sending_client() {
        SendingClient::Relayed { address, .. } => address.to_string(),
        _ => panic!("{peer:?}"),
    });
    let asked: Vec<_> = asked.collect();
    assert_eq!(asked, [CLIENT, "198.51.100.8", CLIENT]);
    let checks = checks.lock().unwrap();
    let is_same = |one: usize, other: usize| checks[one].is_some() && checks[one] == checks[other];
    assert!(is_same(0, 1) && is_same(2, 3) && is_same(2, 5) && is_same(6, 7));
    assert!(!is_same(0, 2) && !is_same(2, 6) && !is_same(0, 6));
}

#[tokio::test]
async fn xforward_commands_add_up_for_the_message_that_follows() {
    let scratch = Scratch::open("xforward").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let postfix = |client: &str| {
        format!(
            "XFORWARD NAME=client.example ADDR={client} PORT=36564\r\n\
             XFORWARD PROTO=ESMTP HELO=client.example IDENT=4F1 SOURCE=REMOTE\r\n"
        )
    };
    let first = (Some(address(CLIENT)), Some("client.example"));
    let second = (Some(address("198.51.100.8")), Some("client.example"));
    let xclient = "XCLIENT ADDR=198.51.100.9 HELO=other.example\r\n";
    let of_xclient = (Some(address("198.51.100.9")), Some("other.example"));
    let xforward = postfix(CLIENT);
    let refused = "MAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nMAIL FROM:<>\r\nRSET\r\n";
    for (said, expected) in [
        (format!("{xforward}{MESSAGE}"), vec![first]),
        // For this message alone.
        (
            format!("{xforward}{MESSAGE}{MESSAGE}"),
            vec![first, (None, None)],
        ),
        (
            format!("{xforward}{MESSAGE}{}{MESSAGE}", postfix("198.51.100.8")),
            vec![first, second],
        ),
        // However it ends, and if it never starts.
        (format!("{xforward}{refused}{MESSAGE}"), vec![(None, None)]),
        (format!("{xforward}RSET\r\n{MESSAGE}"), vec![(None, None)]),
        (format!("{xforward}{HELLO}{MESSAGE}"), vec![(None, None)]),
        // A sender that is refused starts nothing.
        (
            format!("{xforward}MAIL FROM:<> SIZE=9999999\r\n{MESSAGE}"),
            vec![first],
        ),
        // The last value given is the one that counts.
        (
            format!("{xforward}XFORWARD HELO=[UNAVAILABLE]\r\n{MESSAGE}"),
            vec![(first.0, None)],
        ),
        // It stands for the client of `XCLIENT`, whole, and for no longer.
        (
            format!("{xclient}{HELLO}XFORWARD ADDR={CLIENT}\r\n{MESSAGE}{MESSAGE}"),
            vec![(first.0, None), of_xclient],
        ),
        // Another client is not the one of the message to come.
        (
            format!("{xforward}{xclient}{HELLO}{MESSAGE}"),
            vec![of_xclient],
        ),
    ] {
        let heard = relay_says(&stage, &format!("{HELLO}{said}")).await;
        assert_eq!(clients(&heard), expected, "{said}");
    }
    let heard = relay_says(&stage, &format!("{HELLO}{xforward}{MESSAGE}")).await;
    let expected = [
        "220",
        "250",
        STORED,
        STORED,
        "250 2.1.0",
        "250 2.1.5",
        "354",
        STORED,
    ];
    assert_eq!(heard.codes(), expected);
}

#[tokio::test]
async fn a_relay_command_that_is_wrong_changes_nothing() {
    let scratch = Scratch::open("relay-malformed").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let too_long = format!("NAME={}", "a".repeat(256));
    for wrong in [
        "",
        "ADDR",
        "ADDR=+4",
        "ADDR=198.51.100.8+0A",
        "ADDR=client.example",
        "ADDR=198.51.100.8 ADDR=198.51.100.8",
        "ADDR=198.51.100.8 LOGIN=user01",
        "ADDR=198.51.100.8 UNHEARD=1",
        &too_long,
    ] {
        for command in ["XCLIENT", "XFORWARD"] {
            // Only `XCLIENT` would have the peer say `EHLO` again.
            let stream = format!(
                "XCLIENT HELO=first.example\r\n{HELLO}XFORWARD ADDR={CLIENT}\r\n\
                 {command} {wrong}\r\n{MESSAGE}"
            );
            let heard = relay_says(&stage, &stream).await;
            assert_eq!(heard.codes()[4], "501 5.5.4", "{command} {wrong}");
            let expected = [(Some(address(CLIENT)), None)];
            assert_eq!(clients(&heard), expected, "{command} {wrong}");
            assert_eq!(heard.events, [Event::MessageStored]);
        }
    }
}

#[tokio::test]
async fn no_client_changes_in_a_transaction() {
    let scratch = Scratch::open("relay-transaction").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for command in [
        "XCLIENT ADDR=198.51.100.8",
        "XFORWARD ADDR=198.51.100.8",
        "XCLIENT ADDR=client.example",
    ] {
        let stream = format!(
            "{HELLO}XFORWARD ADDR={CLIENT}\r\nMAIL FROM:<>\r\n{command}\r\n\
             RCPT TO:<user01@example.org>\r\n{command}\r\nBDAT 1\r\na{command}\r\nBDAT 0 LAST\r\n\
             {MESSAGE}"
        );
        let heard = relay_says(&stage, &stream).await;
        let codes = heard.codes();
        assert_eq!(
            [&codes[4], &codes[6], &codes[8]],
            ["503 5.5.1"; 3],
            "{command}"
        );
        let expected = [(Some(address(CLIENT)), None), (None, None)];
        assert_eq!(clients(&heard), expected, "{command}");
        assert_eq!(heard.delivered[0].text, b"a");
    }
}

/// It learns nothing of what is wrong with its command either.
#[tokio::test]
async fn a_peer_that_is_no_relay_cannot_speak_for_another_one() {
    let scratch = Scratch::open("no-relay").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for command in ["XCLIENT", "XFORWARD"] {
        for said in [
            " ADDR=198.51.100.7 HELO=client.example",
            " ADDR=nowhere",
            "",
        ] {
            for (peer, is_relay) in [(PEER, false), (address("192.0.2.26"), false), (RELAY, true)] {
                let stream = format!("{HELLO}{command}{said}\r\nEHLO a\r\n{MESSAGE}");
                let heard = stage.hear_from(peer, &[stream.as_bytes()], false).await;
                if is_relay {
                    assert_ne!(heard.codes()[2], "502 5.5.1", "{command}{said}");
                    continue;
                }
                assert_eq!(heard.codes()[2], "502 5.5.1", "{command}{said}");
                let expected = [Event::RelayCommandRefused, Event::MessageStored];
                assert_eq!(heard.events, expected);
                let [message] = heard.delivered.as_slice() else {
                    panic!("{heard:?}");
                };
                assert_eq!(message.envelope.peer, Peer::direct(peer));
            }
        }
    }
    let tries = "XCLIENT ADDR=198.51.100.7\r\n".repeat(SMTP_IDLE_COMMANDS_MAX + 1);
    let heard = stage.say(&tries).await;
    assert_eq!(heard.codes().last().expect("a reply"), "421 4.7.0");
}

#[tokio::test]
async fn a_relay_relays_to_nobody_but_the_accounts_of_this_server() {
    let scratch = Scratch::open("relay-refused").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let xforward = format!("XFORWARD ADDR={CLIENT}\r\n");
    for (recipient, code) in [
        ("user01@example.net", "550 5.7.1"),
        ("nobody@example.org", "550 5.1.1"),
        ("closed@example.org", "550 5.2.1"),
    ] {
        let stream = format!("{HELLO}{xforward}MAIL FROM:<>\r\nRCPT TO:<{recipient}>\r\n");
        let heard = relay_says(&stage, &stream).await;
        assert_eq!(heard.codes()[4], code);
    }
}

/// The header names who connected, whoever the client was.
#[tokio::test]
async fn the_received_header_names_the_relay() {
    let scratch = Scratch::open("relay-received").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let client = format!("ADDR={CLIENT} HELO=client.example\r\n");
    let stream = format!("XCLIENT {client}{HELLO}XFORWARD {client}{MESSAGE}");
    let heard = relay_says(&stage, &stream).await;
    let [message] = heard.delivered.as_slice() else {
        panic!("{heard:?}");
    };
    let expected = "from relay.example.net ([192.0.2.25])";
    assert_eq!(message.received[0], expected);
    assert!(!message.received.concat().contains("client"));
    assert_eq!(message.envelope.hello, "relay.example.net");
}

/// Another client is no way to have a limit forgotten.
#[tokio::test]
async fn what_limits_a_relay_goes_on_whomever_it_speaks_for() {
    let scratch = Scratch::open("relay-limits").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let xclient = format!("XCLIENT ADDR={CLIENT}\r\n");
    let heard = relay_says(&stage, &xclient.repeat(SMTP_IDLE_COMMANDS_MAX + 1)).await;
    assert_eq!(heard.codes().last().expect("a reply"), "421 4.7.0");
    assert_eq!(heard.events, [Event::TooManyCommands]);

    let refused = "MAIL FROM:<>\r\nRCPT TO:<user01@example.net>\r\n";
    let refused = format!("{xclient}{HELLO}{refused}RSET\r\n");
    let stream = refused.repeat(SMTP_RECIPIENTS_REFUSED_MAX + 1);
    let heard = relay_says(&stage, &stream).await;
    assert_eq!(heard.codes().last().expect("a reply"), "421 4.7.0");
    assert_eq!(heard.events.last(), Some(&Event::TooManyRefusedRecipients));
}

#[tokio::test]
async fn the_bytes_a_relay_sends_for_nothing_add_up_over_its_clients() {
    let scratch = Scratch::open("relay-bytes").await;
    let stage = Stage::new(scratch.store.spool().clone());
    // One byte less is left.
    let most = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;
    let stream = format!("BDAT 1\r\naXCLIENT ADDR={CLIENT}\r\n{HELLO}BDAT {most}\r\n");
    let heard = relay_says(&stage, &stream).await;
    let expected = ["220", "503 5.5.1", "220", "250", "503 5.5.1"];
    assert_eq!(heard.codes(), expected);
    assert_eq!(heard.events, [Event::TooManyBytes]);
}

#[tokio::test(start_paused = true)]
async fn the_time_of_a_session_goes_on_over_its_clients() {
    let scratch = Scratch::open("relay-time").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let (mut peer, stream) = tokio::io::duplex(1 << 16);
    let talk = async {
        let command = format!("XCLIENT ADDR={CLIENT}\r\n");
        while peer.write_all(command.as_bytes()).await.is_ok() {
            tokio::time::sleep(SMTP_COMMAND_TIMEOUT / 2).await;
        }
        let mut heard = String::new();
        let _ = peer.read_to_string(&mut heard).await;
        let last = heard.lines().last().expect("a reply");
        assert!(last.starts_with("421 4.4.2 "), "{last}");
    };
    let session = async { tokio::join!(stage.serve(stream, RELAY), talk) };
    // The peer sees the end at its next command.
    let slack = SMTP_COMMAND_TIMEOUT;
    let (_, given) = timed(&stage, session).await;
    assert!(given >= SMTP_SESSION_TIMEOUT && given <= SMTP_SESSION_TIMEOUT + slack);
}

#[tokio::test]
async fn xforward_brings_a_message_no_nearer() {
    let scratch = Scratch::open("xforward-idle").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let stream = format!("XFORWARD ADDR={CLIENT}\r\n").repeat(SMTP_IDLE_COMMANDS_MAX + 1);
    for (peer, code) in [(RELAY, STORED), (PEER, "502 5.5.1")] {
        let heard = stage.hear_from(peer, &[stream.as_bytes()], false).await;
        let codes = heard.codes();
        assert_eq!(
            codes[1..=SMTP_IDLE_COMMANDS_MAX],
            vec![code; SMTP_IDLE_COMMANDS_MAX]
        );
        assert_eq!(codes[SMTP_IDLE_COMMANDS_MAX + 1..], ["421 4.7.0"]);
        assert_eq!(heard.events.last(), Some(&Event::TooManyCommands));
    }
}

/// A relay brings what strangers guess, and the mail of everybody: it waits
/// for none of it, and its client does when it comes itself.
#[tokio::test(start_paused = true)]
async fn a_relay_does_not_wait_for_what_strangers_guess_through_it() {
    let scratch = Scratch::open("relay-guesses").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let guess = "MAIL FROM:<>\r\nRCPT TO:<nobody@example.org>\r\nRSET\r\n";
    let itself = format!("{HELLO}{guess}");
    for (client, waits) in [("", false), ("XFORWARD ADDR=198.51.100.7\r\n", true)] {
        for _ in 0..2 * SMTP_GUESSES_MAX {
            let stream = format!("{HELLO}{client}{guess}{MESSAGE}");
            let (heard, given) = timed(&stage, relay_says(&stage, &stream)).await;
            assert_eq!(heard.delivered.len(), 1, "{client}");
            assert_eq!(given, Duration::ZERO, "{client}");
            assert!(!heard.events.contains(&Event::TooManyUnknownRecipients));
        }
        let reads = [itself.as_bytes()];
        let heard = stage.hear_from(address(CLIENT), &reads, true);
        let (heard, _) = timed(&stage, heard).await;
        let has_waited = heard.events.contains(&Event::TooManyUnknownRecipients);
        assert_eq!(has_waited, waits, "{client}");
    }
    // Nor does its own address count.
    assert_eq!(stage.server.guesses.counted(), 1);
}

/// Each message of strangers may name a recipient that is refused: they would
/// close a session the relay keeps.
#[tokio::test]
async fn a_relay_keeps_its_session_as_long_as_it_brings_messages() {
    const MANY: usize = 3 * SMTP_RECIPIENTS_REFUSED_MAX;
    let scratch = Scratch::open("relay-refused-often").await;
    let stage = Stage::new(scratch.store.spool().clone());
    for refused in ["nobody@example.org", "user01@example.net"] {
        let refused = format!("RCPT TO:<{refused}>\r\n");
        let message = MESSAGE.replace("DATA", &format!("{refused}DATA"));
        let stream = format!("{HELLO}{}QUIT\r\n", message.repeat(MANY));
        let heard = relay_says(&stage, &stream).await;
        assert_eq!(heard.delivered.len(), MANY);
        assert_eq!(heard.codes().last().expect("a reply"), "221 2.0.0");

        // Without one it is closed as any other, and so is another one.
        let without = "MAIL FROM:<>\r\n".to_owned() + &refused + "RSET\r\n";
        let without = without.repeat(MANY);
        let without = format!("{HELLO}{message}{without}");
        for (peer, stream, stored) in [
            (RELAY, &without, 1),
            (PEER, &stream, SMTP_RECIPIENTS_REFUSED_MAX),
        ] {
            let heard = stage.hear_from(peer, &[stream.as_bytes()], false).await;
            assert_eq!(heard.delivered.len(), stored, "{peer}");
            assert_eq!(heard.codes().last().expect("a reply"), "421 4.7.0");
            assert_eq!(heard.events.last(), Some(&Event::TooManyRefusedRecipients));
            let refusals = heard
                .codes()
                .into_iter()
                .filter(|code| code.starts_with("550"));
            let of_message = usize::from(peer == RELAY);
            assert_eq!(refusals.count(), SMTP_RECIPIENTS_REFUSED_MAX + of_message);
        }
    }
}
