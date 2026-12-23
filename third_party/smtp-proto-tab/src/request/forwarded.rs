/*
 * SPDX-FileCopyrightText: 2026 Romain G.
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Written for Tabellarius, not part of smtp-proto, which has neither command.
 */

//! `XCLIENT` and `XFORWARD`, two extensions of Postfix by which a relay says
//! who gave it the mail, as its `XCLIENT_README` and `XFORWARD_README`
//! describe them.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Error, Forwarded, ForwardedClient};

use super::parser::decode_hexchars;

/// The longest value, as it is sent.
const MAX_VALUE_LEN: usize = 255;
const UNAVAILABLE: &str = "[UNAVAILABLE]";
const IPV6_PREFIX: &str = "IPV6:";
/// What Postfix masks in a value it takes, beside the space: the value may
/// go into a header, where these have a meaning.
const HEADER_SPECIALS: &[u8] = br#"<>()\";@"#;

/// What the value of an attribute is.
#[derive(Clone, Copy)]
pub(crate) enum Holds {
    Address,
    Helo,
    /// Nothing the caller is given. It is not judged: the client of the relay
    /// may have chosen it, and a refusal would lose the address beside it.
    Unused,
}

/// What a command takes, by the names of its attributes.
pub(crate) type Attributes = &'static [(&'static str, Holds)];

/// The names of a login and of the address and port the client connected to
/// are left out: no relay says who is authenticated here, nor where.
pub(crate) const XCLIENT_ATTRIBUTES: Attributes = &[
    ("NAME", Holds::Unused),
    ("ADDR", Holds::Address),
    ("PORT", Holds::Unused),
    ("PROTO", Holds::Unused),
    ("HELO", Holds::Helo),
];

pub(crate) const XFORWARD_ATTRIBUTES: Attributes = &[
    ("NAME", Holds::Unused),
    ("ADDR", Holds::Address),
    ("PORT", Holds::Unused),
    ("PROTO", Holds::Unused),
    ("HELO", Holds::Helo),
    ("IDENT", Holds::Unused),
    ("SOURCE", Holds::Unused),
];

/// What `EHLO` offers after the name of the command.
pub(crate) fn attribute_names(attributes: Attributes) -> String {
    let names: Vec<_> = attributes.iter().map(|&(name, _)| name).collect();
    names.join(" ")
}

/// Reads `text`, what follows the name of the command.
pub(super) fn forwarded_client<'a>(
    attributes: Attributes,
    syntax: &'static str,
    text: &'a str,
) -> Result<ForwardedClient<Cow<'a, str>>, Error> {
    let mut client = ForwardedClient::default();
    let mut seen = Vec::new();
    for word in text.split(' ').filter(|word| !word.is_empty()) {
        let (given, value) = word
            .split_once('=')
            .filter(|(name, _)| !name.is_empty())
            .ok_or(Error::SyntaxError { syntax })?;
        let Some(&(name, holds)) = attributes
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(given))
        else {
            return Err(Error::UnsupportedParameter {
                param: given.to_ascii_uppercase(),
            });
        };
        if seen.contains(&name) {
            return Err(Error::RepeatedParameter {
                param: name.to_owned(),
            });
        }
        seen.push(name);
        let invalid = Error::InvalidParameter { param: name };
        let is_too_long = value.len() > MAX_VALUE_LEN;
        let value = decode(value).ok_or(invalid.clone())?;
        let is_known = !value.eq_ignore_ascii_case(UNAVAILABLE);
        match holds {
            Holds::Address if is_known => {
                client.address = Forwarded::Known(address(&value).ok_or(invalid)?);
            }
            Holds::Address => client.address = Forwarded::Unavailable,
            Holds::Helo if is_known && !is_too_long && value.bytes().all(is_usable) => {
                client.helo = Forwarded::Known(value);
            }
            Holds::Helo => client.helo = Forwarded::Unavailable,
            Holds::Unused if is_too_long => return Err(invalid),
            Holds::Unused => {}
        }
    }
    if seen.is_empty() {
        return Err(Error::SyntaxError { syntax });
    }
    Ok(client)
}

/// What `value` encodes, or `None` where it is empty or not xtext. A `=` is
/// taken as it is, which is how Postfix sends one, against RFC 3461.
fn decode(value: &str) -> Option<Cow<'_, str>> {
    let is_xtext = !value.is_empty() && value.bytes().all(|ch| ch.is_ascii_graphic());
    is_xtext.then(|| decode_hexchars(value.into()))?
}

/// Whether a `HELO` name that has `ch` can be put in a header and in a log.
fn is_usable(ch: u8) -> bool {
    ch.is_ascii_graphic() && !HEADER_SPECIALS.contains(&ch)
}

fn address(text: &str) -> Option<IpAddr> {
    match text.split_at_checked(IPV6_PREFIX.len()) {
        Some((prefix, address)) if prefix.eq_ignore_ascii_case(IPV6_PREFIX) => {
            address.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        }
        _ => text.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Request;
    use crate::request::receiver::RequestReceiver;

    type Client = Result<ForwardedClient<String>, Error>;

    /// The longest value, as the two documents give it, and what Postfix
    /// masks (`NEUTER_CHARACTERS` of `smtpd.c`): written again, since they
    /// are facts about another program.
    const LONGEST_VALUE: usize = 255;
    const MASKED_BY_POSTFIX: &[u8] = b" <>()\\\";@";

    /// Every command, with what it takes.
    const COMMANDS: [(&str, Attributes); 2] = [
        ("XCLIENT", XCLIENT_ATTRIBUTES),
        ("XFORWARD", XFORWARD_ATTRIBUTES),
    ];

    fn read(line: &str) -> Client {
        let line = format!("{line}\r\n");
        let mut receiver = RequestReceiver::new(line.len());
        let request = receiver.ingest(&mut line.as_bytes().iter());
        match request.map(Request::into_owned) {
            Ok(Request::Xclient { client }) if line.to_uppercase().starts_with("XCLIENT ") => {
                client
            }
            Ok(Request::Xforward { client }) if line.to_uppercase().starts_with("XFORWARD ") => {
                client
            }
            other => panic!("{line:?} gives {other:?}"),
        }
    }

    fn known(address: Option<&str>, helo: Option<&str>) -> Client {
        Ok(ForwardedClient {
            address: address.map_or(Forwarded::NotGiven, |address| {
                Forwarded::Known(address.parse().expect("an address"))
            }),
            helo: helo.map_or(Forwarded::NotGiven, |helo| {
                Forwarded::Known(helo.to_owned())
            }),
        })
    }

    /// `smtp_proto.c` of Postfix 3.12 writes these two for each message, with
    /// the attributes it knows among those offered.
    #[test]
    fn the_commands_of_the_client_of_postfix_are_read() {
        for (line, address, helo) in [
            (
                "XFORWARD NAME=client.example.org ADDR=192.0.2.1 PORT=52100",
                Some("192.0.2.1"),
                None,
            ),
            (
                "XFORWARD NAME=client.example.org ADDR=IPv6:2001:db8::1 PORT=52100",
                Some("2001:db8::1"),
                None,
            ),
            // Its address has no name.
            (
                "XFORWARD ADDR=192.0.2.1 PORT=52100",
                Some("192.0.2.1"),
                None,
            ),
            (
                "XFORWARD PROTO=ESMTP HELO=client.example.org IDENT=4XyZ0b1Wz9z3N7 SOURCE=REMOTE",
                None,
                Some("client.example.org"),
            ),
            (
                "XFORWARD PROTO=ESMTP HELO=[IPv6:2001:db8::1] IDENT=3CF6B2AAE8 SOURCE=REMOTE",
                None,
                Some("[IPv6:2001:db8::1]"),
            ),
            // It encodes a `+` and leaves a `=`, which is not xtext.
            (
                "XFORWARD PROTO=SMTP HELO=a=b=+2Bc IDENT=3CF6B2AAE8 SOURCE=REMOTE",
                None,
                Some("a=b=+c"),
            ),
            // `my "printer"+1`, masked, then encoded.
            (
                "XFORWARD PROTO=SMTP HELO=my??printer?+2B1 IDENT=3CF6B2AAE8 SOURCE=REMOTE",
                None,
                Some("my??printer?+1"),
            ),
            // A message of the relay itself.
            ("XFORWARD IDENT=3CF6B2AAE8 SOURCE=LOCAL", None, None),
        ] {
            assert_eq!(read(line), known(address, helo), "{line}");
        }
    }

    #[test]
    fn the_examples_of_the_documents_are_read() {
        for (line, address, helo) in [
            (
                "XCLIENT NAME=spike.porcupine.org ADDR=168.100.189.2",
                Some("168.100.189.2"),
                None,
            ),
            (
                "XFORWARD NAME=spike.porcupine.org ADDR=168.100.189.2 PROTO=ESMTP",
                Some("168.100.189.2"),
                None,
            ),
            (
                "XFORWARD HELO=spike.porcupine.org",
                None,
                Some("spike.porcupine.org"),
            ),
        ] {
            assert_eq!(read(line), known(address, helo), "{line}");
        }
    }

    #[test]
    fn names_and_fixed_values_are_read_in_any_case_and_between_any_spaces() {
        for (command, _) in COMMANDS {
            for line in [
                format!("{command} ADDR=IPV6:2001:DB8::1 HELO=a.example PROTO=ESMTP"),
                format!("{command} addr=ipv6:2001:db8::1 helo=a.example proto=esmtp")
                    .to_lowercase(),
                format!("  {command}   Helo=a.example  Addr=IPv6:2001:db8::1  ")
                    .trim_start()
                    .to_owned(),
            ] {
                let expected = known(Some("2001:db8::1"), Some("a.example"));
                assert_eq!(read(&line), expected, "{line}");
            }
        }
    }

    #[test]
    fn every_attribute_may_be_unavailable() {
        for (command, attributes) in COMMANDS {
            for (name, _) in attributes {
                for value in ["[UNAVAILABLE]", "[Unavailable]", "+5Bunavailable+5d"] {
                    let expected = ForwardedClient {
                        address: match *name {
                            "ADDR" => Forwarded::Unavailable,
                            _ => Forwarded::NotGiven,
                        },
                        helo: match *name {
                            "HELO" => Forwarded::Unavailable,
                            _ => Forwarded::NotGiven,
                        },
                    };
                    let line = format!("{command} {name}={value}");
                    assert_eq!(read(&line), Ok(expected), "{line}");
                }
            }
        }
        assert_eq!(read("XCLIENT NAME=[TEMPUNAVAIL]"), known(None, None));
    }

    #[test]
    fn what_is_wrong_in_one_attribute_refuses_the_command() {
        let long = "a".repeat(LONGEST_VALUE + 1);
        for (name, value) in [
            ("ADDR", ""),
            ("ADDR", "client.example.org"),
            ("ADDR", "192.0.2.256"),
            ("ADDR", "192.0.2.01"),
            ("ADDR", "[192.0.2.1]"),
            ("ADDR", "192.0.2.0/24"),
            ("ADDR", "2001:db8::1"),
            ("ADDR", "IPV6:192.0.2.1"),
            ("ADDR", "IPV6:"),
            ("ADDR", "IPV6:fe80::1%eth0"),
            ("ADDR", "192.0.2.1+20"),
            ("ADDR", "192.0.2.1+0D+0A"),
            ("ADDR", long.as_str()),
            ("HELO", ""),
            ("HELO", "a+2"),
            ("HELO", "a+"),
            ("HELO", "a+zz"),
            ("HELO", "\u{e9}"),
            ("NAME", ""),
            ("NAME", "a+2"),
            ("NAME", "\u{e9}"),
            ("NAME", long.as_str()),
            ("PORT", "+"),
            ("PROTO", long.as_str()),
        ] {
            for (command, attributes) in COMMANDS {
                let (param, _) = attributes
                    .iter()
                    .find(|(known, _)| *known == name)
                    .expect("an attribute of both");
                let refusal = Err(Error::InvalidParameter { param });
                let line = format!("{command} {name}={value}");
                assert_eq!(read(&line), refusal, "{line}");
                // Beside one that is right, in either order.
                let right = if name == "ADDR" {
                    "HELO=a.example"
                } else {
                    "ADDR=192.0.2.1"
                };
                for line in [
                    format!("{command} {right} {name}={value}"),
                    format!("{command} {name}={value} {right}"),
                ] {
                    assert_eq!(read(&line), refusal, "{line}");
                }
            }
        }
    }

    /// Whoever talks to the relay chooses it, so it does not take the address
    /// beside it away.
    #[test]
    fn a_helo_name_that_cannot_be_used_is_unavailable() {
        let longest = "a".repeat(LONGEST_VALUE);
        let masked = MASKED_BY_POSTFIX.iter().map(|ch| format!("a+{ch:02X}b"));
        let raw = ["a<b", "a@b.example", "\"a\""].map(str::to_owned);
        let others = ["a+0Ab", "a+0D+0Ab", "a+00", "a+7F", "a+80", "a+C3+A9"].map(str::to_owned);
        let too_long = [format!("{longest}a"), format!("{longest}+2B")];
        for (command, _) in COMMANDS {
            let names = masked.clone().chain(raw.clone());
            for helo in names.chain(others.clone()).chain(too_long.clone()) {
                let line = format!("{command} HELO={helo} ADDR=192.0.2.1");
                let expected = ForwardedClient {
                    address: Forwarded::Known("192.0.2.1".parse().expect("an address")),
                    helo: Forwarded::Unavailable,
                };
                assert_eq!(read(&line), Ok(expected), "{line}");
            }
            let line = format!("{command} HELO={longest}");
            assert_eq!(read(&line), known(None, Some(&longest)));
        }
    }

    #[test]
    fn the_value_of_an_attribute_nothing_uses_is_not_judged() {
        let longest = "a".repeat(LONGEST_VALUE);
        for (command, attributes) in COMMANDS {
            let unused = attributes
                .iter()
                .filter(|(_, holds)| matches!(holds, Holds::Unused));
            for (name, _) in unused {
                for value in [
                    "a..b",
                    "65536",
                    "-",
                    "a=b",
                    "<a>",
                    "+0D+0A+00",
                    "+C3+A9",
                    &longest,
                ] {
                    let line = format!("{command} ADDR=192.0.2.1 {name}={value}");
                    assert_eq!(read(&line), known(Some("192.0.2.1"), None), "{line}");
                }
            }
        }
    }

    /// A command goes into a trace of the session with what it says.
    #[test]
    fn nothing_of_the_client_goes_into_a_log() {
        let request = Request::Xforward {
            client: read("XFORWARD ADDR=192.0.2.1 HELO=a.example"),
        };
        let shown = "Xforward { client: Ok(ForwardedClient { address: Known, helo: Known }) }";
        assert_eq!(format!("{request:?}"), shown);
        let client = read("XCLIENT ADDR=[UNAVAILABLE]").expect("taken");
        let shown = "ForwardedClient { address: Unavailable, helo: NotGiven }";
        assert_eq!(format!("{client:?}"), shown);
    }

    #[test]
    fn both_requests_have_the_name_of_their_command() {
        let client = read("XCLIENT ADDR=192.0.2.1");
        let xclient = Request::Xclient {
            client: client.clone(),
        };
        assert_eq!(xclient.name(), "XCLIENT");
        assert_eq!(Request::Xforward { client }.name(), "XFORWARD");
    }

    #[test]
    fn an_attribute_is_given_once_and_is_one_the_command_takes() {
        for (command, attributes) in COMMANDS {
            for (name, _) in attributes {
                let line = format!(
                    "{command} {name}=[UNAVAILABLE] {}=[UNAVAILABLE]",
                    name.to_lowercase()
                );
                let param = (*name).to_owned();
                assert_eq!(read(&line), Err(Error::RepeatedParameter { param }));
            }
        }
        for (command, name) in [
            // Who is authenticated, and where the client connected.
            ("XCLIENT", "LOGIN"),
            ("XCLIENT", "DESTADDR"),
            ("XCLIENT", "DESTPORT"),
            ("XFORWARD", "LOGIN"),
            // In the source of Postfix, not in its document.
            ("XCLIENT", "REVERSE_NAME"),
            ("XCLIENT", "IDENT"),
            ("XCLIENT", "SOURCE"),
            ("XCLIENT", "ADDRESS"),
            ("XFORWARD", "ADD"),
        ] {
            for line in [
                format!("{command} {name}=a"),
                format!("{command} ADDR=192.0.2.1 {}=a", name.to_lowercase()),
            ] {
                let param = name.to_owned();
                let refusal = Err(Error::UnsupportedParameter { param });
                assert_eq!(read(&line), refusal, "{line}");
            }
        }
    }

    #[test]
    fn a_command_has_one_attribute_at_least_and_nothing_else() {
        for (command, _) in COMMANDS {
            for rest in [
                "",
                " ",
                " ADDR",
                " =192.0.2.1",
                " ADDR=192.0.2.1 HELO",
                " ADDR = 192.0.2.1",
                " 192.0.2.1",
            ] {
                let line = format!("{command}{rest} ");
                assert!(
                    matches!(read(&line), Err(Error::SyntaxError { syntax }) if syntax.starts_with(command)),
                    "{line}"
                );
            }
        }
    }

    /// A line that is refused for all it holds, before its command is known.
    #[test]
    fn the_rules_of_every_line_come_first() {
        let long = format!("XCLIENT HELO={}\r\n", "a".repeat(500));
        for (line, refusal) in [
            (long.as_str(), Error::LineTooLong),
            ("XCLIENT\tADDR=192.0.2.1\r\n", Error::InvalidCharacter),
            ("XCLIENT HELO=a\u{202e}\r\n", Error::InvalidCharacter),
            ("XCLIENT HELO=a\0\r\n", Error::InvalidFraming),
            ("XCLIENT HELO=a\nb\r\n", Error::InvalidFraming),
            ("XCLIENTS ADDR=192.0.2.1\r\n", Error::UnknownCommand),
            ("XFORWARDS ADDR=192.0.2.1\r\n", Error::UnknownCommand),
        ] {
            let mut receiver = RequestReceiver::new(512);
            let read = receiver.ingest(&mut line.as_bytes().iter());
            assert_eq!(read, Err(refusal), "{line:?}");
        }
    }
}
