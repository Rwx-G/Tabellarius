//! What an `APPEND` says before its message (RFC 3501, section 6.3.11), and
//! what its message is held to while it comes.

use imap_codec::CommandCodec;
use imap_codec::decode::Decoder;
use imap_types::command::CommandBody;

use crate::message_change::{Flags, TooManyFlags};
use crate::scanner::{Head, Scanner};

/// The name of the command.
pub(crate) const APPEND: &str = "APPEND";

/// Whether the literal announced at the end of `so_far` is the message of an
/// `APPEND`: any but the first, when that is the name of the Mailbox.
pub(crate) fn announces_a_message(so_far: &[u8]) -> bool {
    let Some(Head {
        name,
        mut arguments,
        ..
    }) = Scanner::new(so_far).head()
    else {
        return false;
    };
    let is_the_name = arguments.space().is_some() && arguments.is_at_announcement();
    name.eq_ignore_ascii_case(APPEND) && !is_the_name
}

/// What comes before a message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AppendHead {
    /// The Mailbox, as it was sent.
    pub(crate) name: Vec<u8>,
    pub(crate) flags: Result<Flags, TooManyFlags>,
    /// The date the client gives the message (UTC Unix milliseconds).
    pub(crate) received_at_unix_ms: Option<i64>,
    /// Whether the client says that the header may be in UTF-8 (RFC 6855,
    /// section 4). A parenthesis then follows the message.
    pub(crate) in_utf8: bool,
}

impl AppendHead {
    /// Reads `so_far`, which ends where the message is announced. Nothing when
    /// it is malformed.
    pub(crate) fn read(so_far: &[u8]) -> Option<Self> {
        let mut rest = Scanner::new(so_far).head()?.arguments;
        rest.space()?;
        let name = rest.astring_bytes()?;
        rest.space()?;
        let flags = if rest.is_at_list() {
            let flags = Flags::read(&mut rest, false)?;
            rest.space()?;
            flags
        } else {
            Ok(Flags::default())
        };
        let received_at_unix_ms = match rest.quoted_date() {
            Some(date) => {
                rest.space()?;
                Some(unix_ms(date)?)
            }
            None => None,
        };
        let in_utf8 = !rest.is_at_binary_announcement() && !rest.is_at_announcement();
        if in_utf8 {
            if !rest.atom()?.eq_ignore_ascii_case("UTF8") {
                return None;
            }
            rest.space()?;
            rest.open()?;
            if !rest.is_at_binary_announcement() {
                return None;
            }
        }
        Some(Self {
            name,
            flags,
            received_at_unix_ms,
            in_utf8,
        })
    }

    /// Whether `tail` is what follows the message of a command that ends.
    pub(crate) fn is_ended_by(in_utf8: bool, tail: &[u8]) -> bool {
        tail == if in_utf8 { &b")\r\n"[..] } else { b"\r\n" }
    }
}

/// The moment `date` is, a `date-time` in its quotes. The codec reads one in
/// this command alone.
fn unix_ms(date: &[u8]) -> Option<i64> {
    let command = [b"a APPEND a ", date, b" {0}\r\n\r\n"].concat();
    let (_, command) = CommandCodec::new().decode(&command).ok()?;
    match command.body {
        CommandBody::Append { date, .. } => Some(date?.as_ref().timestamp_millis()),
        _ => None,
    }
}

/// Finds a byte past ASCII in the header of a message that comes in parts.
#[derive(Default)]
pub(crate) struct HeaderBytes {
    is_over: bool,
    /// Whether the line has a byte already.
    has_begun: bool,
    pub(crate) has_utf8: bool,
}

impl HeaderBytes {
    pub(crate) fn look_at(&mut self, part: &[u8]) {
        if self.is_over {
            return;
        }
        for &byte in part {
            match byte {
                b'\n' if !self.has_begun => {
                    self.is_over = true;
                    return;
                }
                b'\n' => self.has_begun = false,
                b'\r' => {}
                _ => {
                    self.has_begun = true;
                    self.has_utf8 |= !byte.is_ascii();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_announced_after_the_name_alone() {
        for (so_far, expected) in [
            ("a APPEND {5}\r\n", false),
            ("a append {5+}\r\n", false),
            ("a APPEND {5}\r\nInbox {9}\r\n", true),
            ("a APPEND Inbox {9}\r\n", true),
            ("a APPEND Inbox ~{9+}\r\n", true),
            ("a append \"{\" (\\Seen) UTF8 (~{9}\r\n", true),
            // Malformed, which the reader of the head says.
            ("a APPEND{9}\r\n", true),
            ("a APPEND ~{9}\r\n", true),
            ("a APPENDS a {9}\r\n", false),
            ("a CREATE {9}\r\n", false),
            (" {9}\r\n", false),
        ] {
            assert_eq!(announces_a_message(so_far.as_bytes()), expected, "{so_far}");
        }
    }

    #[test]
    fn a_head_is_read_in_every_form() {
        let read =
            |arguments: &str| AppendHead::read(format!("a APPEND {arguments}\r\n").as_bytes());
        let plain = AppendHead {
            name: b"a b".to_vec(),
            flags: Ok(Flags::default()),
            received_at_unix_ms: None,
            in_utf8: false,
        };
        for arguments in ["\"a b\" {3}", "\"a b\" () {3+}", "{3}\r\na b ~{3}"] {
            assert_eq!(read(arguments).as_ref(), Some(&plain), "{arguments}");
        }
        for (date, expected) in [
            ("01-Jan-1970 00:00:00 +0000", 0),
            (" 1-jan-1970 02:00:00 +0100", 3_600_000),
            ("31-Dec-1969 23:59:59 -0000", -1_000),
        ] {
            let arguments = format!("x (\\Deleted $a) \"{date}\" UTF8 (~{{3}}");
            let head = read(&arguments).expect("well formed");
            assert_eq!(head.received_at_unix_ms, Some(expected), "{date}");
            assert_eq!(head.flags, Flags::of(["\\Deleted", "$a"]));
            assert!(head.in_utf8);
        }
        for malformed in [
            "x{3}",
            "x  {3}",
            "x (a {3}",
            "x (a){3}",
            "x \"01-Jan-1970\" {3}",
            "x \"32-Jan-1970 00:00:00 +0000\" {3}",
            "x \"01-Jan-1970 00:00:00 +0000\"{3}",
            "x \"01-Jan-1970 00:00:00 +0000\" (a) {3}",
            "x UTF8 {3}",
            "x UTF8 ({3}",
            "x UTF7 (~{3}",
            "x BINARY ~{3}",
            "~{3}",
        ] {
            assert_eq!(read(malformed), None, "{malformed}");
        }
    }

    #[test]
    fn a_byte_past_ascii_is_found_in_the_header_alone() {
        for (message, expected) in [
            ("Subject: a\r\n\r\n\u{e9}", false),
            ("Subject: a\n\n\u{e9}", false),
            ("\r\n\u{e9}", false),
            ("Subject: \u{e9}\r\n\r\n", true),
            ("Subject: a\r\nTo: \u{e9}", true),
        ] {
            for size in [1, message.len()] {
                let mut header = HeaderBytes::default();
                message
                    .as_bytes()
                    .chunks(size)
                    .for_each(|part| header.look_at(part));
                assert_eq!(header.has_utf8, expected, "{message:?}");
            }
        }
    }
}
