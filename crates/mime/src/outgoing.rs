//! The header of a message an application gives to be sent: who it says it is
//! from, and the same header without what its recipients are not to see and
//! with what they expect.
//!
//! Whoever reads the message afterwards must find the `From` that was checked
//! here, and no other. So a header two readers could understand in two ways is
//! refused, where [`read`](crate::read()) would make the best of it.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::described::address_entries;
use crate::message::AddressEntry;
use crate::scan::Openings;

/// The fields that name recipients nobody is to see.
const BLIND: [&str; 2] = ["Bcc", "Resent-Bcc"];
/// The fields in which software between the application and this server writes
/// down where the application is.
const TELL_THE_CLIENT: [&str; 2] = ["Received", "X-Originating-IP"];
/// The field in which a server says what it found of who sent a message. None
/// has judged this one: whoever reads it in a copy on this server would take
/// what the application wrote for what the server found.
const FOUND_BY_A_SERVER: &str = "Authentication-Results";

const CRLF: &[u8] = b"\r\n";

/// Why a header is not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidHeader {
    /// A line is neither a field nor the rest of one.
    Line,
    /// There is no `From`, or an empty one.
    NoFrom,
    /// There are several.
    RepeatedFrom,
    /// It holds a group, several mailboxes, what is no address, or beside the
    /// one address what some reader would take for another.
    FromMailboxes,
}

impl fmt::Display for InvalidHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Line => "a line of its header is no header field",
            Self::NoFrom => "it has no From",
            Self::RepeatedFrom => "it has more than one From",
            Self::FromMailboxes => "its From is not one mailbox",
        })
    }
}

impl std::error::Error for InvalidHeader {}

impl InvalidHeader {
    /// Every reason.
    pub const ALL: [Self; 4] = [
        Self::Line,
        Self::NoFrom,
        Self::RepeatedFrom,
        Self::FromMailboxes,
    ];
}

/// A field as it is written, its line end included if it has one.
#[derive(Clone, Copy)]
struct Field<'x> {
    name: &'x [u8],
    /// Without the line end.
    value: &'x [u8],
    written: &'x [u8],
}

impl Field<'_> {
    fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }

    fn is_empty(&self) -> bool {
        self.value.trim_ascii().is_empty()
    }
}

/// The header of a message to send, read. It holds no list of its fields, which
/// would take many times what a header of short ones does.
pub struct OutgoingHeader<'x> {
    fields: Fields<'x>,
    from: String,
    /// Whether an empty line ends it, and not the message.
    is_ended: bool,
}

impl<'x> OutgoingHeader<'x> {
    /// Reads `header`: a message up to its first empty line, which is part of
    /// it, or all of a message that has none.
    ///
    /// ```
    /// use tabellarius_mime::{InvalidHeader, OutgoingHeader};
    ///
    /// let header = OutgoingHeader::read(b"From: Shop <shop@example.org>\r\n\r\n")?;
    /// assert_eq!(header.from(), "shop@example.org");
    /// let none = OutgoingHeader::read(b"Subject: a\r\n\r\n").map(|_| ());
    /// assert_eq!(none, Err(InvalidHeader::NoFrom));
    /// # Ok::<(), InvalidHeader>(())
    /// ```
    pub fn read(header: &'x [u8]) -> Result<Self, InvalidHeader> {
        let fields = Fields { rest: header };
        let mut walked = fields;
        let mut from = None;
        let mut is_repeated = false;
        // To the end first: a line no reader agrees on makes the rest of it
        // worth nothing.
        while let Some(field) = walked.next_field()? {
            if field.is("From") {
                is_repeated |= from.replace(field).is_some();
            }
        }
        if is_repeated {
            return Err(InvalidHeader::RepeatedFrom);
        }
        let is_ended = walked.rest.starts_with(CRLF);
        let from = from.filter(|from| !from.is_empty());
        let from = one_mailbox(from.ok_or(InvalidHeader::NoFrom)?.value)?;
        Ok(Self {
            fields,
            from,
            is_ended,
        })
    }

    /// The address in its `From`, as it is written.
    pub fn from(&self) -> &str {
        &self.from
    }

    /// The header to send. Without the fields of blind recipients, those that
    /// claim what a server found, and those in which a relay before this server
    /// wrote the address `client`. With
    /// `date` and `message_id` as its `Date` and `Message-ID` when it has none
    /// that says something. Every other field is as it came, in its place; a
    /// last line that did not end does.
    pub fn written(&self, client: IpAddr, date: &str, message_id: &str) -> Vec<u8> {
        let client = client.to_canonical();
        let added = [("Date", date), ("Message-ID", message_id)];
        let lacks = |name: &str| {
            let mut those = self.fields.filter(|field| field.is(name));
            those.all(|field| field.is_empty())
        };
        let lacking: Vec<(&str, &str)> =
            added.into_iter().filter(|(name, _)| lacks(name)).collect();
        let is_kept = |field: &Field<'_>| {
            let is_one_of = |names: &[&str]| names.iter().any(|name| field.is(name));
            let is_replaced = lacking.iter().any(|(name, _)| field.is(name));
            let tells = || is_one_of(&TELL_THE_CLIENT) && holds_address(field.value, client);
            !is_one_of(&BLIND) && !field.is(FOUND_BY_A_SERVER) && !is_replaced && !tells()
        };
        let room = self.fields.map(|field| field.written.len());
        let room = room.sum::<usize>() + 2 * CRLF.len();
        let mut header = Vec::with_capacity(
            room + lacking
                .iter()
                .map(|(name, value)| name.len() + b": ".len() + value.len() + CRLF.len())
                .sum::<usize>(),
        );
        for (name, value) in &lacking {
            header.extend_from_slice(name.as_bytes());
            header.extend_from_slice(b": ");
            header.extend_from_slice(value.as_bytes());
            header.extend_from_slice(CRLF);
        }
        for field in self.fields.filter(is_kept) {
            header.extend_from_slice(field.written);
            if !field.written.ends_with(CRLF) {
                header.extend_from_slice(CRLF);
            }
        }
        if self.is_ended {
            header.extend_from_slice(CRLF);
        }
        header
    }
}

/// The fields of a header, from first to last. What is left of it in the end is
/// its empty line, or nothing.
#[derive(Clone, Copy)]
struct Fields<'x> {
    rest: &'x [u8],
}

impl<'x> Fields<'x> {
    /// The next field, unless the header ends here.
    ///
    /// What some readers pass over and others do not is no field: a blank before
    /// the colon, a fold with nothing on it, which looks like the empty line, a
    /// line end that is not CRLF, a NUL.
    fn next_field(&mut self) -> Result<Option<Field<'x>>, InvalidHeader> {
        let header = self.rest;
        if header.is_empty() || header.starts_with(CRLF) {
            return Ok(None);
        }
        let (line, mut end) = first_line(header)?;
        let colon = line.iter().position(|byte| *byte == b':');
        let name = &line[..colon.ok_or(InvalidHeader::Line)?];
        // A fold at the start of a header has a blank here.
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return Err(InvalidHeader::Line);
        }
        let mut value_end = line.len();
        while matches!(header.get(end), Some(b' ' | b'\t')) {
            let (fold, length) = first_line(&header[end..])?;
            if fold.trim_ascii().is_empty() {
                return Err(InvalidHeader::Line);
            }
            value_end = end + fold.len();
            end += length;
        }
        self.rest = &header[end..];
        Ok(Some(Field {
            name,
            value: &header[name.len() + b":".len()..value_end],
            written: &header[..end],
        }))
    }
}

impl<'x> Iterator for Fields<'x> {
    type Item = Field<'x>;

    /// Ends at a line that is no field: [`OutgoingHeader::read`] refused those.
    fn next(&mut self) -> Option<Field<'x>> {
        self.next_field().ok().flatten()
    }
}

/// The first line of `text` without its end, and how long it is with it.
fn first_line(text: &[u8]) -> Result<(&[u8], usize), InvalidHeader> {
    let length = text.windows(CRLF.len()).position(|pair| pair == CRLF);
    let line = &text[..length.unwrap_or(text.len())];
    if line
        .iter()
        .any(|byte| matches!(byte, b'\r' | b'\n' | b'\0'))
    {
        return Err(InvalidHeader::Line);
    }
    let whole = length.map_or(text.len(), |length| length + CRLF.len());
    Ok((line, whole))
}

/// The address of the one mailbox in the raw `value` of a `From`, which holds
/// nothing else that a reader could take for an address.
fn one_mailbox(value: &[u8]) -> Result<String, InvalidHeader> {
    let mut found = None;
    let mut is_one = true;
    address_entries(value, false, |entry| match entry {
        AddressEntry::Mailbox(mailbox) => is_one &= found.replace(mailbox).is_none(),
        AddressEntry::Group(_) | AddressEntry::GroupEnd => is_one = false,
    });
    found
        .filter(|_| is_one)
        .and_then(|mailbox| mailbox.address)
        .filter(|address| names_only(value, address.as_bytes()))
        .ok_or(InvalidHeader::FromMailboxes)
}

/// Whether `value` is `address` alone, or a name and `address` between angle
/// brackets, comments aside (RFC 5322, section 3.4), with an end to each quote
/// and comment.
///
/// The reader of the mail that comes in makes the best of what is neither, and
/// others make something else of it: `ceo@bank.example <shop@example.org>` is
/// from the one or from the other. A name that is no quoted text may hold the
/// very same address, as some applications write it. A control character is a
/// blank for some and part of the address for others.
fn names_only(value: &[u8], address: &[u8]) -> bool {
    let is_control = |byte: &u8| byte.is_ascii_control() && !b"\t\r\n".contains(byte);
    if value.iter().any(is_control) {
        return false;
    }
    let mut openings = Openings::default();
    let (mut first, mut last) = (None, 0);
    let (mut has_brackets, mut names_another) = (false, false);
    let mut at = 0;
    while let Some(&byte) = value.get(at) {
        let rest = &value[at..];
        let length = match byte {
            _ if byte.is_ascii_whitespace() => {
                at += 1;
                continue;
            }
            b'(' => match openings.after_comment(rest) {
                Some(length) => {
                    at += length;
                    continue;
                }
                None => return false,
            },
            // Nothing but a comment follows the brackets.
            _ if has_brackets => return false,
            b'"' => match openings.after_quoted(rest) {
                Some(length) => length,
                None => return false,
            },
            b'<' => {
                let inside = rest[1..].trim_ascii_start();
                let after = inside.strip_prefix(address).map(<[u8]>::trim_ascii_start);
                match after.and_then(|after| after.strip_prefix(b">")) {
                    Some(after) => {
                        has_brackets = true;
                        at = value.len() - after.len();
                    }
                    None => return false,
                }
                continue;
            }
            // An end without a start, and what hides the next character from
            // some even outside of quotes.
            b')' | b'>' | b'\\' => return false,
            _ => {
                let is_over = |byte: &u8| byte.is_ascii_whitespace() || b"()\"<>\\".contains(byte);
                let length = rest.iter().position(is_over).unwrap_or(rest.len());
                let word = &rest[..length];
                // A quoted text that touches it may be the start of its local part.
                let is_whole = !value[..at].ends_with(b"\"") && !rest[length..].starts_with(b"\"");
                let is_same = is_whole && word.eq_ignore_ascii_case(address);
                names_another |= word.contains(&b'@') && !is_same;
                length
            }
        };
        first = first.or(Some(at));
        at += length;
        last = at;
    }
    let names_it = match has_brackets {
        true => !names_another,
        false => first.is_some_and(|first| value[first..last] == *address),
    };
    names_it && is_plain(address)
}

/// Whether `address` has one `@` and nothing that separates addresses, but in a
/// local part that is a quoted text.
fn is_plain(address: &[u8]) -> bool {
    const SPECIALS: &[u8] = b"()<>[]:;@\\,\"";
    let is_atom = |text: &[u8]| {
        let is_of_none = |byte: &u8| *byte <= b' ' || SPECIALS.contains(byte);
        !text.is_empty() && !text.iter().any(is_of_none)
    };
    let Some(at) = address.iter().rposition(|byte| *byte == b'@') else {
        return false;
    };
    let (local_part, domain) = (&address[..at], &address[at + 1..]);
    let is_quoted = local_part.starts_with(b"\"")
        && Openings::default().after_quoted(local_part) == Some(local_part.len());
    is_atom(domain) && (is_quoted || is_atom(local_part))
}

/// Whether `client` is written in `text`, in any of the forms an address has:
/// in brackets, before a port, as an IPv4 address mapped into IPv6, with zeros
/// in front of a number, or behind the `IPv6:` of a literal.
fn holds_address(text: &[u8], client: IpAddr) -> bool {
    let is_ipv4 = |byte: u8| byte.is_ascii_digit() || byte == b'.';
    let is_ipv6 = |byte: u8| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.');
    let mut runs = runs(text, is_ipv4).map(|(_, run)| ipv4(run));
    let mut longer = self::runs(text, is_ipv6).map(|(before, run)| ipv6(before, run));
    runs.any(|address| address == Some(client)) || longer.any(|address| address == Some(client))
}

/// The longest runs of bytes that `are` of one kind, each with the text before
/// it.
fn runs(text: &[u8], are: impl Fn(u8) -> bool) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        at += text[at..].iter().position(|byte| are(*byte))?;
        let (before, rest) = text.split_at(at);
        let length = rest.iter().take_while(|byte| are(**byte)).count();
        at += length;
        Some((before, &rest[..length]))
    })
}

/// The address `run` is. `std` takes no zeros in front of a number.
fn ipv4(run: &[u8]) -> Option<IpAddr> {
    let run = std::str::from_utf8(run).ok()?.trim_matches('.');
    let mut numbers = run.split('.');
    let mut octets = [0; 4];
    for octet in &mut octets {
        *octet = numbers.next()?.parse().ok()?;
    }
    numbers
        .next()
        .is_none()
        .then(|| IpAddr::V4(Ipv4Addr::from(octets)))
}

/// The address `run` is, when `before` stands before it.
fn ipv6(before: &[u8], run: &[u8]) -> Option<IpAddr> {
    const TAG: &[u8] = b"IPv";
    let start = before.len().saturating_sub(TAG.len());
    let is_tagged = before[start..].eq_ignore_ascii_case(TAG);
    let run = run.strip_prefix(b"6:").filter(|_| is_tagged).unwrap_or(run);
    let run = std::str::from_utf8(run).ok()?.trim_end_matches('.');
    // A colon of the sentence, not the two that stand for zeros.
    let run = match run.strip_suffix(':') {
        Some(shorter) if !shorter.ends_with(':') => shorter,
        _ => run,
    };
    let address: Ipv6Addr = run.parse().ok()?;
    Some(IpAddr::V6(address).to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATE: &str = "Fri, 1 Jan 2027 10:00:00 +0000";
    const ID: &str = "<1@example.org>";

    fn client() -> IpAddr {
        "192.0.2.1".parse().expect("an address")
    }

    fn refused(header: &str) -> Option<InvalidHeader> {
        OutgoingHeader::read(header.as_bytes()).err()
    }

    fn written(header: &str) -> String {
        let read = OutgoingHeader::read(header.as_bytes());
        let read = read.unwrap_or_else(|error| panic!("{header:?}: {error}"));
        String::from_utf8(read.written(client(), DATE, ID)).expect("text")
    }

    #[test]
    fn a_line_that_readers_may_understand_in_two_ways_is_refused() {
        for line in [
            "no field",
            ": nameless",
            "From : b@example.org",
            "From\t: b@example.org",
            "Fr om: b@example.org",
            "Fr\u{e9}: a",
            "Fr\u{1}om: b@example.org",
            "X: a\r\n ",
            "X: a\r\n \t\r\n b",
            "X: a\nFrom: b@example.org",
            "X: a\rFrom: b@example.org",
            "X: a\0b",
        ] {
            for header in [
                format!("From: a@example.org\r\n{line}\r\n\r\n"),
                format!("{line}\r\nFrom: a@example.org\r\n\r\n"),
                format!("From: a@example.org\r\n{line}"),
            ] {
                assert_eq!(refused(&header), Some(InvalidHeader::Line), "{header:?}");
            }
        }
        // The rest of no field.
        let header = " a: b\r\nFrom: a@example.org\r\n\r\n";
        assert_eq!(refused(header), Some(InvalidHeader::Line));
    }

    #[test]
    fn a_message_is_from_one_mailbox() {
        for (fields, reason) in [
            ("", InvalidHeader::NoFrom),
            ("Sender: a@example.org\r\n", InvalidHeader::NoFrom),
            ("From:\r\n", InvalidHeader::NoFrom),
            ("From:  \r\n", InvalidHeader::NoFrom),
            (
                "From: a@example.org\r\nfrom: a@example.org\r\n",
                InvalidHeader::RepeatedFrom,
            ),
            (
                "From:\r\nFROM: a@example.org\r\n",
                InvalidHeader::RepeatedFrom,
            ),
            (
                "From: a@example.org, b@example.org\r\n",
                InvalidHeader::FromMailboxes,
            ),
            (
                "From: a@example.org,\r\n b@example.org\r\n",
                InvalidHeader::FromMailboxes,
            ),
            ("From: a@example.org, b\r\n", InvalidHeader::FromMailboxes),
            (
                "From: team: a@example.org;\r\n",
                InvalidHeader::FromMailboxes,
            ),
            ("From: team:;\r\n", InvalidHeader::FromMailboxes),
            ("From: Shop\r\n", InvalidHeader::FromMailboxes),
            ("From: (nobody)\r\n", InvalidHeader::FromMailboxes),
            (
                "From: <a@example.org> <b@example.org>\r\n",
                InvalidHeader::FromMailboxes,
            ),
        ] {
            let header = format!("Subject: a\r\n{fields}\r\n");
            assert_eq!(refused(&header), Some(reason), "{fields:?}");
        }
        // Another reader finds another address in these, or none.
        for value in [
            "ceo@bank.example <shop@example.org>",
            "<shop@example.org> ceo@bank.example",
            "\"ceo@bank.example <shop@example.org>",
            "(x <shop@example.org> ceo@bank.example",
            "\"ceo\"@bank.example <shop@example.org>",
            "\"x\"ceo@bank.example <shop@example.org>",
            "ceo(x)@bank.example <shop@example.org>",
            "\\\"ceo@bank.example\\\" <shop@example.org>",
            "ceo@bank.example shop@example.org",
            "shop@example.org ceo@bank.example",
            "shop@example.org (x) ceo",
            "<shop@example.org> Shop",
            "<shop@example.org> \"Shop\"",
            "Shop <shop@example.org",
            "Shop> <shop@example.org>",
            "Shop) <shop@example.org>",
            "\"Shop\"shop@example.org <shop@example.org>",
            "shop@example.org\"Shop\" <shop@example.org>",
            "\u{c}shop@example.org",
            "ceo@bank.example\u{b}<shop@example.org>",
            "Shop <\u{c}shop@example.org>",
            "<ceo@bank.example@example.org>",
            "<ceo@bank.example,shop@example.org>",
            "ceo@bank.example@example.org",
            "<@bank.example:shop@example.org>",
            "<(ceo@bank.example) shop@example.org>",
            "Shop <shop@example.org> (x",
        ] {
            let header = format!("From: {value}\r\n\r\n");
            let reason = Some(InvalidHeader::FromMailboxes);
            assert_eq!(refused(&header), reason, "{value:?}");
        }
        for (value, address) in [
            ("a@example.org", "a@example.org"),
            ("\"Shop, Ltd\"\r\n <A@Example.org>", "A@Example.org"),
            ("\"a b\"@example.org (Ann)", "\"a b\"@example.org"),
            ("(Ann) < a@example.org > (b@x)", "a@example.org"),
            ("A@example.org <a@example.org>", "a@example.org"),
            ("\"b@x\" <a@example.org>", "a@example.org"),
            ("\"b \\\" <b@x>\" <a@example.org>", "a@example.org"),
            (
                "Ann (b@x) Lee <\"<b@x>\"@example.org>",
                "\"<b@x>\"@example.org",
            ),
            ("\u{c9}lan\r\n <a@example.org>", "a@example.org"),
        ] {
            let header = format!("FROM:{value}\r\n\r\n");
            let read = OutgoingHeader::read(header.as_bytes());
            let read = read.unwrap_or_else(|error| panic!("{value:?}: {error}"));
            assert_eq!(read.from(), address);
        }
    }

    #[test]
    fn what_is_there_and_says_something_stays_byte_for_byte() {
        for header in [
            "Date: x\r\nFrom: a@example.org\r\nMessage-ID: <x>\r\n\r\n",
            "From:a@example.org\r\nDATE:x\r\nmessage-id:\r\n <x>\r\nTo:  b,\r\n\tc \r\nX:\r\n\r\n",
            "Date: x\r\nDate:\r\nMessage-ID: x\r\nFrom: \u{e9}@example.org\r\nSubject: \u{e9}\r\n\r\n",
            "Date: x\r\nMessage-ID: x\r\nFrom: a@example.org\r\n",
        ] {
            assert_eq!(written(header), header);
        }
        // A message that is a header and has no last line end.
        let header = "Date: x\r\nMessage-ID: x\r\nFrom: a@example.org";
        assert_eq!(written(header), format!("{header}\r\n"));
    }

    #[test]
    fn what_every_message_has_is_added_when_it_says_nothing() {
        for (empty, added) in [
            ("", format!("Date: {DATE}\r\nMessage-ID: {ID}\r\n")),
            (
                "date:\r\nMessage-Id: \t\r\n",
                format!("Date: {DATE}\r\nMessage-ID: {ID}\r\n"),
            ),
        ] {
            let header = format!("{empty}From: a@example.org\r\n\r\n");
            let expected = format!("{added}From: a@example.org\r\n\r\n");
            assert_eq!(written(&header), expected);
        }
        let header = "Date: x\r\nFrom: a@example.org\r\n\r\n";
        assert_eq!(written(header), format!("Message-ID: {ID}\r\n{header}"));
    }

    #[test]
    fn the_blind_recipients_go_wherever_they_are() {
        let kept = "Date: x\r\nMessage-ID: x\r\nFrom: a@example.org\r\n";
        for name in BLIND {
            for name in [name.to_owned(), name.to_uppercase(), name.to_lowercase()] {
                let blind = format!("{name}: b@example.org,\r\n c@example.org\r\n");
                let header = format!("{blind}{kept}{blind}\r\n");
                assert_eq!(written(&header), format!("{kept}\r\n"));
                // As the last line, which does not end.
                assert_eq!(written(&format!("{kept}{name}: b@example.org")), kept);
            }
        }
        let header = format!("{kept}X-Bcc: b\r\nBccs: b\r\n\r\n");
        assert_eq!(written(&header), header);
    }

    /// Whoever it names as the server that found it.
    #[test]
    fn what_a_server_would_have_found_goes() {
        let kept = "Date: x\r\nMessage-ID: x\r\nFrom: a@example.org\r\n";
        let name = FOUND_BY_A_SERVER;
        for name in [name.to_owned(), name.to_uppercase(), name.to_lowercase()] {
            let found = format!("{name}: mail.example.org;\r\n dmarc=pass\r\n{name}: x\r\n");
            let header = format!("{found}{kept}{found}\r\n");
            assert_eq!(written(&header), format!("{kept}\r\n"));
        }
    }

    #[test]
    fn a_trace_that_tells_the_address_of_the_client_goes() {
        let kept = "Date: x\r\nMessage-ID: x\r\nFrom: a@example.org\r\n";
        for name in TELL_THE_CLIENT {
            let header = format!("{name}: from app ([192.0.2.1])\r\n by relay\r\n{kept}\r\n");
            assert_eq!(written(&header), format!("{kept}\r\n"), "{name}");
            let other = format!("{name}: from app ([192.0.2.10])\r\n{kept}\r\n");
            assert_eq!(written(&other), other, "{name}");
        }
        // Any other field is the application's own.
        let header = format!("X-Note: 192.0.2.1\r\n{kept}\r\n");
        assert_eq!(written(&header), header);
    }

    #[test]
    fn an_address_is_found_in_every_form_it_has() {
        let found = |client: &str, text: &str| {
            let client: IpAddr = client.parse().expect("an address");
            holds_address(text.as_bytes(), client)
        };
        for text in [
            "192.0.2.1",
            "[192.0.2.1]",
            "(192.0.2.1:2525)",
            "ip=192.0.2.1;",
            "at 192.0.2.1.",
            "[IPv6:::ffff:192.0.2.1]",
            "::ffff:c000:201",
            "192.000.002.001",
        ] {
            assert!(found("192.0.2.1", text), "{text}");
        }
        for text in [
            "",
            "192.0.2.10",
            "1192.0.2.1",
            "192.0.2",
            "1.192.0.2.1",
            "192.0.2.256",
        ] {
            assert!(!found("192.0.2.1", text), "{text}");
        }
        for text in [
            "2001:db8::1",
            "[2001:DB8:0:0:0:0:0:1]:2525",
            "([IPv6:2001:db8::1])",
            "[ipv6:2001:0db8::0001]",
            "from 2001:db8::1: hello",
            "at 2001:db8::1.",
            "2001:db8::1%eth0",
        ] {
            assert!(found("2001:db8::1", text), "{text}");
        }
        for text in [
            "2001:db8::10",
            "2001:db8::",
            "::1",
            "IPv6:db8::1",
            "12:34:56",
        ] {
            assert!(!found("2001:db8::1", text), "{text}");
        }
        assert!(found("2001:db8::", "2001:db8::"));
    }

    #[test]
    fn what_is_written_reads_as_the_same_message() {
        let header = "Bcc: b@example.org\r\nFrom: a@example.org\r\n\r\n";
        let once = written(header);
        assert_eq!(written(&once), once);
    }

    #[test]
    fn every_reason_says_something_else() {
        let texts: std::collections::BTreeSet<_> =
            InvalidHeader::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(texts.len(), InvalidHeader::ALL.len());
    }
}
