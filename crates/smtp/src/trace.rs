//! The `Received` header of a message, and those it came with.

use std::net::IpAddr;

use tabellarius_tls::Negotiated;
use tabellarius_types::utc::Rfc5322;

/// The longest name RFC 5321 (section 4.5.3.1.2) has.
const LONGEST_NAME: usize = 255;

/// What a session used to send a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    Smtp,
    Esmtp,
    Utf8Smtp,
}

impl Transport {
    /// Its name in RFC 5321 (section 4.4), RFC 3848 and RFC 6531 (section
    /// 4.3). After `HELO` no name says that there was TLS: the `tls` clause
    /// alone does.
    const fn name(self, is_encrypted: bool) -> &'static str {
        match (self, is_encrypted) {
            (Self::Smtp, _) => "SMTP",
            (Self::Esmtp, false) => "ESMTP",
            (Self::Esmtp, true) => "ESMTPS",
            (Self::Utf8Smtp, false) => "UTF8SMTP",
            (Self::Utf8Smtp, true) => "UTF8SMTPS",
        }
    }
}

/// `name`, given by a peer in `EHLO`, as one word that can neither end the
/// line nor open the comment the server puts its own findings in.
pub(crate) fn word(name: &str) -> String {
    let word: String = name
        .chars()
        .take(LONGEST_NAME)
        .map(|character| match character {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '-' | '_' | ':' | '[' | ']' => character,
            _ => '?',
        })
        .collect();
    if word.is_empty() {
        "unknown".to_owned()
    } else {
        word
    }
}

/// The lines of the value of a `Received` header, in the order they are
/// written; `hello` is a [`word`]. The cipher and the group of `tls` have the
/// clause of RFC 8314 (section 4.3), and its version, which has none, the
/// comment after it.
pub(crate) fn received(
    hello: &str,
    peer: IpAddr,
    mail_host: &str,
    transport: Transport,
    tls: Option<&Negotiated>,
    id: &str,
    unix_ms: i64,
) -> [String; 3] {
    let literal = match peer.to_canonical() {
        IpAddr::V4(address) => format!("[{address}]"),
        IpAddr::V6(address) => format!("[IPv6:{address}]"),
    };
    let transport = transport.name(tls.is_some());
    let tls = tls_clause(tls);
    [
        format!("from {hello} ({literal})"),
        format!("by {mail_host} with {transport} id {id}{tls};"),
        Rfc5322(unix_ms).to_string(),
    ]
}

/// The same for a message its sender signed in to submit. It says nothing of
/// where the client is, nor how it calls itself: every recipient would read it.
/// The names of its transports are those of RFC 3848 and RFC 6531 (section
/// 4.3).
pub(crate) fn submitted(
    mail_host: &str,
    smtputf8: bool,
    tls: Option<&Negotiated>,
    id: &str,
    unix_ms: i64,
) -> [String; 2] {
    let transport = match smtputf8 {
        true => "UTF8SMTPSA",
        false => "ESMTPSA",
    };
    let tls = tls_clause(tls);
    [
        format!("by {mail_host} with {transport} id {id}{tls};"),
        Rfc5322(unix_ms).to_string(),
    ]
}

fn tls_clause(tls: Option<&Negotiated>) -> String {
    tls.map_or_else(String::new, |tls| {
        let group = tls.group.map(|group| format!(" group {group}"));
        let group = group.unwrap_or_default();
        format!(" tls {}{group} ({})", tls.cipher, tls.version)
    })
}

/// Counts the `Received` headers of a message read in parts.
pub(crate) struct ReceivedCounter {
    count: usize,
    place: Place,
}

/// Where the next byte of a message stands.
#[derive(Clone, Copy)]
enum Place {
    /// After so many letters of the name, at the start of a line.
    Name(usize),
    /// Further on a line of the headers.
    Line,
    /// After the empty line that ends the headers.
    Body,
}

impl ReceivedCounter {
    const NAME: &[u8] = b"Received";

    pub(crate) const fn new() -> Self {
        Self {
            count: 0,
            place: Place::Name(0),
        }
    }

    /// Reads the next part of the message, whose lines end with CRLF alone.
    pub(crate) fn read(&mut self, part: &[u8]) {
        for &byte in part {
            self.place = match (self.place, byte) {
                (Place::Body, _) => return,
                (Place::Name(0), b'\r') => Place::Body,
                (_, b'\n') => Place::Name(0),
                (Place::Name(letters), _) => match Self::NAME.get(letters) {
                    Some(letter) if letter.eq_ignore_ascii_case(&byte) => Place::Name(letters + 1),
                    // RFC 5322 (section 4.5) lets old mail have spaces there.
                    None if matches!(byte, b' ' | b'\t') => self.place,
                    None if byte == b':' => {
                        self.count += 1;
                        Place::Line
                    }
                    _ => Place::Line,
                },
                (Place::Line, _) => Place::Line,
            };
        }
    }

    pub(crate) const fn count(&self) -> usize {
        self.count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_one_word_whatever_the_peer_said() {
        for (name, expected) in [
            ("mx1.example.net", "mx1.example.net"),
            ("[192.0.2.1]", "[192.0.2.1]"),
            ("[IPv6:2001:db8::1]", "[IPv6:2001:db8::1]"),
            ("a printer", "a?printer"),
            ("x ([192.0.2.9]) by y; z", "x??[192.0.2.9]??by?y??z"),
            ("a\r\nX: b", "a??X:?b"),
            ("caf\u{e9}", "caf?"),
            ("", "unknown"),
        ] {
            assert_eq!(word(name), expected);
        }
        assert_eq!(word(&"a".repeat(1_000)).len(), LONGEST_NAME);
    }

    #[test]
    fn the_header_says_what_the_server_found() {
        for (peer, literal) in [
            ("192.0.2.1", "[192.0.2.1]"),
            ("::ffff:192.0.2.1", "[192.0.2.1]"),
            ("2001:db8::1", "[IPv6:2001:db8::1]"),
        ] {
            let lines = received(
                "client.example.net",
                peer.parse().expect("an address"),
                "mail.example.org",
                Transport::Esmtp,
                None,
                "abc",
                0,
            );
            assert_eq!(
                lines,
                [
                    format!("from client.example.net ({literal})"),
                    "by mail.example.org with ESMTP id abc;".to_owned(),
                    "Thu, 01 Jan 1970 00:00:00 +0000".to_owned(),
                ]
            );
        }
    }

    #[test]
    fn the_header_says_how_the_message_was_encrypted() {
        for (transport, name, group, clause) in [
            (Transport::Smtp, "SMTP", Some("X25519"), " group X25519"),
            (Transport::Esmtp, "ESMTPS", Some("X25519"), " group X25519"),
            (Transport::Utf8Smtp, "UTF8SMTPS", None, ""),
        ] {
            let tls = Negotiated {
                version: "TLSv1.3",
                cipher: "TLS_AES_256_GCM_SHA384".to_owned(),
                group,
            };
            let peer = "192.0.2.1".parse().expect("an address");
            let [_, by, _] = received(
                "a",
                peer,
                "mail.example.org",
                transport,
                Some(&tls),
                "abc",
                0,
            );
            let expected = format!(
                "by mail.example.org with {name} id abc tls TLS_AES_256_GCM_SHA384{clause} (TLSv1.3);"
            );
            assert_eq!(by, expected);
        }
    }

    #[test]
    fn headers_are_counted_however_they_are_cut_and_the_body_is_not() {
        let message = concat!(
            "Received: from a\r\n",
            " Received: a folded line\r\n",
            "RECEIVED \t: from b\r\n",
            "Received-SPF: pass\r\n",
            "X-Received: c\r\n",
            "Receive: d\r\n",
            "Received\r\n",
            "received:\r\n",
            "\r\n",
            "Received: in the body\r\n",
        );
        for part in 1..=message.len() {
            let mut counter = ReceivedCounter::new();
            for part in message.as_bytes().chunks(part) {
                counter.read(part);
            }
            assert_eq!(counter.count(), 3, "in parts of {part}");
        }
        let mut counter = ReceivedCounter::new();
        counter.read(b"\r\nReceived: a message without headers\r\n");
        assert_eq!(counter.count(), 0);
    }
}
