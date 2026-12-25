//! Address headers.
//!
//! `mail-parser` joins what stands apart: `<ceo@example.co> <m>` gives it
//! the address of somebody else. So the value is cut into mailboxes here,
//! and an address is always one piece of the header as it was written. The
//! parser only decodes the names shown.

use std::borrow::Cow;

use mail_parser::{Address, HeaderForm};
use tabellarius_types::limits::MIME_ADDRESSES_MAX;

use crate::kept::{self, Stops};
use crate::message::{AddressEntry, AddressGroup, Limit, Mailbox};
use crate::scan::Openings;
use crate::words::readable_name;

/// The mailboxes of a raw `value`, whose end is missing when it was `cut`.
pub(crate) fn addresses(value: &[u8], cut: bool, stops: &mut Stops) -> Vec<AddressGroup> {
    let mut list = List::default();
    if entries(value, cut, stops, |entry, _| list.take(entry)).is_none() {
        stops.add(Limit::HeaderValues);
    }
    list.groups
}

/// How much of the end of a value that was cut is always read again, when a
/// text in quotes, a comment or an angle bracket is open there: whoever reads on
/// from there has gone on by the rest of the value at least.
const OPEN_MAX_BYTES: usize = 4 * 1024;

/// What opens and is not closed in what there is of a value that was cut.
#[derive(Default)]
struct Unclosed {
    quote: bool,
    comment: bool,
    angle: bool,
}

/// Whether to read again from `start` what is open in `rest`, the end of a value
/// that was cut, since there may be more of it then. An opening whose item is at
/// the start of the value gains nothing by that: it `is_given_up`, and the
/// next ones of its kind too, or a list of them would be read once for each.
fn is_read_again(start: usize, rest: &[u8], is_given_up: &mut bool) -> bool {
    if rest.len() <= OPEN_MAX_BYTES || start > 0 && !*is_given_up {
        return true;
    }
    *is_given_up = true;
    false
}

/// Whether no bracket follows the one that starts `text`.
fn is_angle_open(text: &[u8]) -> bool {
    let (mut is_quoted, mut is_escaped) = (false, false);
    !text.iter().skip(1).any(|&byte| {
        let is_plain = !std::mem::take(&mut is_escaped);
        is_escaped = is_plain && byte == b'\\';
        is_quoted ^= is_plain && byte == b'"';
        is_plain && !is_quoted && matches!(byte, b'<' | b'>')
    })
}

/// Gives what a raw `value` holds to `take`, in order and with how each was
/// written, until it says that it has no room: nothing then, else how far that went. The end of a value that
/// was `cut` is missing, and what it was cut in is not given.
pub(crate) fn entries(
    value: &[u8],
    cut: bool,
    stops: &mut Stops,
    mut take: impl FnMut(AddressEntry, &[u8]) -> bool,
) -> Option<usize> {
    // A separator in what the value was cut in separates nothing.
    let mut unclosed = Unclosed::default();
    let is_cut_in_word = |rest: &[u8]| {
        cut && rest.len() <= ENCODED_WORD_MAX_BYTES && !rest.iter().any(u8::is_ascii_whitespace)
    };
    let mut openings = Openings::default();
    let mut item = Item::default();
    let mut at = 0;
    while let Some(&byte) = value.get(at) {
        let rest = &value[at..];
        let end = match byte {
            b',' | b';' => {
                let mailbox = std::mem::replace(&mut item, Item::starting_at(at + 1));
                let written = &value[mailbox.start..at];
                let mailbox = mailbox.read(value, at, stops);
                if !mailbox.is_none_or(|mailbox| take(AddressEntry::Mailbox(mailbox), written))
                    || byte == b';' && !take(AddressEntry::GroupEnd, b";")
                {
                    return None;
                }
                at + 1
            }
            b':' if item.angles.is_none() => {
                let written = &value[item.start..at];
                let name = group_name(written, stops);
                if !take(AddressEntry::Group(name), written) {
                    return None;
                }
                item = Item::starting_at(at + 1);
                at + 1
            }
            b'<' => {
                item.end_piece();
                match openings.after_angle(rest) {
                    Some(after) => {
                        item.add_angle(&rest[1..after - 1]);
                        at + after
                    }
                    None if cut
                        && is_angle_open(rest)
                        && is_read_again(item.start, rest, &mut unclosed.angle) =>
                    {
                        return Some(item.start);
                    }
                    None => {
                        item.is_broken = true;
                        at + 1
                    }
                }
            }
            b'(' => match openings.after_comment(rest) {
                Some(after) => {
                    item.end_piece();
                    at + after
                }
                None if cut && is_read_again(item.start, rest, &mut unclosed.comment) => {
                    return Some(item.start);
                }
                None => item.extend_piece(at, 1),
            },
            b'"' => match openings.after_quoted(rest) {
                None if cut && is_read_again(item.start, rest, &mut unclosed.quote) => {
                    return Some(item.start);
                }
                after => item.extend_piece(at, after.unwrap_or(1)),
            },
            b'\\' => item.extend_piece(at, rest.len().min(2)),
            b'=' if item.piece.is_none() => match encoded_word(rest) {
                None if is_cut_in_word(rest) => return Some(item.start),
                length => item.extend_piece(at, length.unwrap_or(1)),
            },
            // A colon in a literal, such as an address of IPv6, opens no
            // group.
            b'[' if value[..at].ends_with(b"@") => match literal(rest) {
                None if is_cut_in_word(rest) => return Some(item.start),
                length => item.extend_piece(at, length.unwrap_or(1)),
            },
            b'@' => {
                item.has_domain = true;
                item.extend_piece(at, 1)
            }
            _ if byte.is_ascii_whitespace() => {
                item.end_piece();
                at + 1
            }
            _ => item.extend_piece(at, 1),
        };
        at = end;
    }
    // The last one of a value that was cut may be the start of another.
    if cut {
        return Some(item.start);
    }
    let written = &value[item.start..];
    let last = item.read(value, value.len(), stops);
    let has_room = last.is_none_or(|mailbox| take(AddressEntry::Mailbox(mailbox), written));
    has_room.then_some(value.len())
}

#[derive(Default)]
struct List {
    groups: Vec<AddressGroup>,
    mailboxes: usize,
    /// Whether the last group is a named one that goes on.
    group_open: bool,
}

impl List {
    /// Adds what comes next. `false` when there is no room for it.
    fn take(&mut self, entry: AddressEntry) -> bool {
        match entry {
            AddressEntry::Group(name) => self.open_group(name),
            AddressEntry::GroupEnd => {
                self.group_open = false;
                true
            }
            AddressEntry::Mailbox(mailbox) => self.push(mailbox),
        }
    }

    /// Adds a mailbox where it stands. `false` when there is no room for it.
    fn push(&mut self, mailbox: Mailbox) -> bool {
        if self.mailboxes == MIME_ADDRESSES_MAX {
            return false;
        }
        let continues = self
            .groups
            .last()
            .is_some_and(|group| self.group_open || group.name.is_none());
        if !continues && !self.add_group(None) {
            return false;
        }
        self.mailboxes += 1;
        if let Some(group) = self.groups.last_mut() {
            group.mailboxes.push(mailbox);
        }
        true
    }

    fn open_group(&mut self, name: String) -> bool {
        self.group_open = true;
        self.add_group(Some(name))
    }

    fn add_group(&mut self, name: Option<String>) -> bool {
        if self.groups.len() == MIME_ADDRESSES_MAX {
            return false;
        }
        self.groups.push(AddressGroup {
            name,
            mailboxes: Vec::new(),
        });
        true
    }
}

/// What stands between two separators.
#[derive(Default)]
struct Item<'x> {
    start: usize,
    /// What is between angle brackets, `None` inside when there are several.
    angles: Option<Option<&'x [u8]>>,
    /// The piece being read: text without white space or comment around it,
    /// quoted text included.
    piece: Option<(usize, usize)>,
    /// The first piece that ended, and how many there are.
    first: Option<(usize, usize)>,
    pieces: usize,
    /// Whether there is an `@` that no quote or comment holds.
    has_domain: bool,
    /// Whether an angle bracket is never closed.
    is_broken: bool,
}

impl<'x> Item<'x> {
    fn starting_at(start: usize) -> Self {
        Self {
            start,
            ..Self::default()
        }
    }

    /// Takes `length` more bytes into the piece, and gives where they end.
    fn extend_piece(&mut self, at: usize, length: usize) -> usize {
        let start = self.piece.map_or(at, |(start, _)| start);
        self.piece = Some((start, at + length));
        at + length
    }

    fn end_piece(&mut self) {
        if let Some(piece) = self.piece.take() {
            self.pieces += 1;
            self.first.get_or_insert(piece);
        }
    }

    fn add_angle(&mut self, content: &'x [u8]) {
        self.angles = Some(match self.angles {
            None => Some(content.trim_ascii()),
            Some(_) => None,
        });
    }

    /// The mailbox, `None` when there is nothing there.
    fn read(mut self, value: &[u8], end: usize, stops: &mut Stops) -> Option<Mailbox> {
        self.end_piece();
        let text = &value[self.start..end];
        let name_alone = |name: Option<String>| Mailbox {
            name,
            address: None,
        };
        let written = match (self.angles, self.first) {
            _ if self.is_broken => None,
            (Some(Some(angle)), _) if local_part(angle) == Some(angle.len()) => {
                // No domain, so nobody to answer.
                let name = display_name(text, stops);
                return Some(name_alone(name.or_else(|| name_of(angle, stops))));
            }
            (Some(angle), _) => angle,
            (None, None) => return None,
            (None, Some((start, end))) if self.has_domain => {
                // An address alone: a space in it leaves two pieces of one.
                (self.pieces == 1).then(|| &value[start..end])
            }
            (None, Some(_)) => return Some(name_alone(name_of(text, stops))),
        };
        let Some(written) = written.filter(|written| is_address(written)) else {
            return Some(Mailbox::default());
        };
        Some(Mailbox {
            name: display_name(text, stops),
            address: kept::address(written, stops),
        })
    }
}

/// Whether `written` is the whole of one address: a local part, an `@` and
/// a domain, or a literal in its place.
fn is_address(written: &[u8]) -> bool {
    let domain = local_part(written)
        .and_then(|length| written[length..].strip_prefix(b"@"))
        .unwrap_or_default();
    let literal = domain
        .strip_prefix(b"[")
        .and_then(|domain| domain.strip_suffix(b"]"));
    let is_domain = match literal {
        Some(literal) => literal.iter().all(|&byte| is_plain(byte) || byte == b':'),
        None => domain.iter().copied().all(is_plain),
    };
    !domain.is_empty() && is_domain && kept::is_exact(written)
}

/// The length of the local part that starts `text`: one quoted text, or
/// plain characters.
fn local_part(text: &[u8]) -> Option<usize> {
    if text.starts_with(b"\"") {
        return Openings::default().after_quoted(text);
    }
    let length = text.iter().take_while(|&&byte| is_plain(byte)).count();
    (length > 0).then_some(length)
}

/// Whether `byte` may be in an address without quotes: the dot, and what is
/// not special (RFC 5322, section 3.2.3).
fn is_plain(byte: u8) -> bool {
    !byte.is_ascii_whitespace() && !b"()<>[]:;@\\,\"".contains(&byte)
}

/// As far as the parser looks for the end of an encoded word. Without this,
/// each start of one would read all that follows it.
const ENCODED_WORD_MAX_BYTES: usize = 998;

/// The length of the encoded word that starts `text` (RFC 2047). It may hold
/// a separator that is none, though it should not. The parser decodes the
/// words found here, and what it does not decode is no word.
fn encoded_word(text: &[u8]) -> Option<usize> {
    let inner = text.strip_prefix(b"=?")?;
    let charset = inner
        .iter()
        .take_while(|&&byte| is_plain(byte) && byte != b'?' && byte != b'=')
        .count();
    let [b'?', b'b' | b'B' | b'q' | b'Q', b'?', encoded @ ..] = &inner[charset..] else {
        return None;
    };
    let end = encoded
        .windows(2)
        .take(ENCODED_WORD_MAX_BYTES)
        .take_while(|pair| !pair[0].is_ascii_whitespace())
        .position(|pair| pair == b"?=")?;
    let start = text.len() - encoded.len();
    (charset > 0).then_some(start + end + b"?=".len())
}

/// The length of the domain literal that starts `text`.
fn literal(text: &[u8]) -> Option<usize> {
    const LONGEST: usize = "[IPv6:]".len() + 45;
    let end = text
        .iter()
        .take(LONGEST)
        .position(|&byte| byte == b']' || byte.is_ascii_whitespace())?;
    (text[end] == b']').then_some(end + 1)
}

/// The name in `text`, which holds no address.
fn name_of(text: &[u8], stops: &mut Stops) -> Option<String> {
    // With one after it, the parser takes nothing in it for an address.
    display_name(&[text, b" <a@b>"].concat(), stops)
}

/// `text` without the carriage returns that end no line and follow a
/// backslash.
///
/// The parser passes them by, and lets the backslash hide what comes next.
/// But when it looks for the end of a quoted local part, at each quote, the
/// backslash hides the carriage return. So one part of it would see quotes
/// where the other sees none, and would read the rest of the text again for
/// each of them.
fn without_hidden_returns(text: &[u8]) -> Cow<'_, [u8]> {
    if !text.windows(2).any(|pair| pair == b"\\\r") {
        return Cow::Borrowed(text);
    }
    let mut kept = Vec::with_capacity(text.len());
    let mut is_escaped = false;
    for (at, &byte) in text.iter().enumerate() {
        let ends_line = text.get(at + 1) == Some(&b'\n');
        if byte == b'\r' && !ends_line && is_escaped {
            continue;
        }
        is_escaped = byte == b'\\' && !is_escaped;
        kept.push(byte);
    }
    Cow::Owned(kept)
}

fn display_name(text: &[u8], stops: &mut Stops) -> Option<String> {
    let text = without_hidden_returns(text);
    let text = readable_name(&text);
    let parsed = HeaderForm::Addresses.parse(&text);
    let name = parsed.value().as_address()?.first()?.name()?;
    Some(kept::text(name, stops)).filter(|name| !name.is_empty())
}

fn group_name(text: &[u8], stops: &mut Stops) -> String {
    let text = without_hidden_returns(text);
    let group = [&readable_name(&text), &b":;"[..]].concat();
    let parsed = HeaderForm::Addresses.parse(&group);
    let name = parsed.value().as_address().and_then(|list| {
        list.iter().find_map(|item| match item {
            Address::Group(group) => group.name(),
            Address::Mailbox(_) => None,
        })
    });
    kept::text(name.unwrap_or_default(), stops)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::Choice;

    fn read(value: &str) -> Vec<AddressGroup> {
        let mut stops = Stops::default();
        let groups = addresses(value.as_bytes(), false, &mut stops);
        assert_eq!(stops.into_limits(), [], "{value:?}");
        groups
    }

    /// The name and the address of the one mailbox of `value`.
    fn one(value: &str) -> (Option<String>, Option<String>) {
        let groups = read(value);
        let [group] = &groups[..] else {
            panic!("{value:?}: {groups:?}");
        };
        let [mailbox] = &group.mailboxes[..] else {
            panic!("{value:?}: {groups:?}");
        };
        (mailbox.name.clone(), mailbox.address.clone())
    }

    /// Wherever a list is cut, what is read of it is the start of the whole
    /// one: no name and no address that nobody wrote.
    #[test]
    fn a_list_that_is_cut_is_the_start_of_the_whole_one() {
        let value = b"ann@example.org, \"Doe, John <x@example.net>\" <john@example.org>, \
            team: (a, b) bob@example.org, =?utf-8?q?A,_b?= <carl@example.org>;, \
            d@[IPv6:2001:db8::1], <e@example.org>, root, f@example.org";
        let listed = |value: &[u8], cut| {
            let mut listed = Vec::new();
            let mut stops = Stops::default();
            let read = entries(value, cut, &mut stops, |entry, _| {
                listed.push(entry);
                true
            });
            (listed, read.expect("there is room"))
        };
        let (whole, _) = listed(value, false);
        assert_eq!(whole.len(), 10);
        for end in 0..=value.len() {
            let (mut start, read) = listed(&value[..end], true);
            // Whoever goes on from there reads all of it.
            start.extend(listed(&value[read..], false).0);
            assert_eq!(start, whole, "{}", value[..end].escape_ascii());
        }
    }

    /// What is left out of a text changes nothing the parser reads in it, but
    /// for where a quoted local part ends: the two parts of the parser that
    /// see quotes agree on it from then on.
    #[test]
    fn a_carriage_return_a_backslash_hides_says_nothing() {
        const PIECES: &[&[u8]] = &[
            b"\\\r",
            b"\\\r\r",
            b"\r",
            b"\\\r\n ",
            b"\r\n ",
            b"\\",
            b"\"",
            b"@",
            b"a",
            b" ",
            b"(",
            b")",
            b"<",
            b">",
            b",",
            b":",
            b";",
            b"=?utf-8?q?b?=",
            b"\xc3\xa9",
        ];
        let mut choice = Choice(0x2545_f491_4f6c_dd1d);
        let mut changed = 0;
        for _ in 0..200_000 {
            let text = [&choice.row(PIECES, 9), &b" <a@b>"[..]].concat();
            let without = without_hidden_returns(&text);
            // Outside quotes the parser takes a backslash past a separator or
            // a fold, so another one after them hides nothing. The carriage
            // return after that one is left out all the same.
            let is_other = |pair: &[u8]| match pair {
                [b'"', b'@'] => true,
                [b'\\', next] => b",;<>\r".contains(next),
                _ => false,
            };
            if without.len() == text.len() || without.windows(2).any(is_other) {
                continue;
            }
            let shown = |text: &[u8]| {
                let parsed = HeaderForm::Addresses.parse(text);
                format!("{:?}", parsed.value()).replace("\\r", "")
            };
            let before = shown(&text);
            // The parser gives nothing of a mailbox whose address holds a
            // control character. Such an address is refused before its name
            // is asked for.
            if before.contains("name: None, address: None") {
                continue;
            }
            assert_eq!(shown(&without), before, "{}", text.escape_ascii());
            changed += 1;
        }
        assert!(changed > 10_000, "{changed}");
        // One that ends a line stays, and one that no backslash is before.
        for text in [&b"\\\r\n a"[..], b"a\rb", b"\\a\r", b"\\\\\r"] {
            assert_eq!(without_hidden_returns(text), text);
        }
        assert_eq!(without_hidden_returns(b"\\\r\r\r\n a"), &b"\\\r\n a"[..]);
        assert_eq!(without_hidden_returns(b"\\\r\\\"\r"), &b"\\\\\"\r"[..]);
    }

    /// Reads `value` as a client of a server is told it: a piece of 6 KiB, then
    /// the next one from where that one went. Gives the bytes read too.
    fn in_pieces(value: &[u8]) -> (Vec<AddressEntry>, usize) {
        const PIECE: usize = 6 * 1024;
        let (mut listed, mut at, mut total) = (Vec::new(), 0, 0);
        loop {
            let piece = &value[at..value.len().min(at + PIECE)];
            let cut = at + piece.len() < value.len();
            total += piece.len();
            let mut stops = Stops::default();
            let read = entries(piece, cut, &mut stops, |entry, _| {
                listed.push(entry);
                true
            });
            let read = read.expect("there is room");
            if !cut {
                return (listed, total);
            }
            assert!(read > 0, "stuck at {at}");
            at += read;
        }
    }

    /// What is open for longer than what is always read again hides its
    /// separators all the same, wherever it is in a piece.
    #[test]
    fn a_long_name_hides_its_addresses_wherever_it_starts() {
        for [open, close] in [["\"", "\" <ann@example.org>"], ["(", ") ann@example.org"]] {
            for before in [0, 1, 100, 280, 330, 700] {
                for length in [1_000, 4_000, 4_150, 4_500, 5_000, 5_900] {
                    let hidden = "ceo@bank.example, ".repeat(length / 18);
                    let start = "b@example.org, ".repeat(before);
                    let end = ", z@example.org".repeat(900);
                    let value = format!("{start}{open}{hidden}{close}{end}");
                    let (listed, _) = in_pieces(value.as_bytes());
                    let is_told = |address: &str| {
                        let of = |entry: &&AddressEntry| {
                            matches!(entry, AddressEntry::Mailbox(mailbox)
                                if mailbox.address.as_deref() == Some(address))
                        };
                        listed.iter().filter(of).count()
                    };
                    let told = ["b@example.org", "ceo@bank.example", "ann@example.org"];
                    assert_eq!(
                        told.map(is_told),
                        [before, 0, 1],
                        "{open} {before} {length}"
                    );
                    assert_eq!(is_told("z@example.org"), 900);
                }
            }
        }
    }

    /// What opens and never closes is not read again for each time it does.
    #[test]
    fn what_never_closes_is_read_a_few_times() {
        for unit in [
            "(,", "<,", "\",", "<,(,", "\",(,", "<\",(,", "a,(,", "a,<\\\",", "<<a@b>,",
        ] {
            let value = unit.repeat(100_000 / unit.len());
            let (_, total) = in_pieces(value.as_bytes());
            assert!(total < 8 * value.len(), "{unit}: {total}");
        }
        // One stray quote ends no list.
        let value = format!("\"Ann <ann@example.org>{}", ", z@example.org".repeat(900));
        assert!(in_pieces(value.as_bytes()).0.len() >= 900);
    }

    #[test]
    fn an_address_is_one_piece_of_the_header() {
        for (value, name, address) in [
            ("a@example.com", None, "a@example.com"),
            (" <a@example.com>\r\n", None, "a@example.com"),
            ("< a@example.com >", None, "a@example.com"),
            ("Ann <a@example.com>", Some("Ann"), "a@example.com"),
            (
                "\"A, <b@example.com>\" <a@example.com>",
                Some("A, <b@example.com>"),
                "a@example.com",
            ),
            ("a@example.com (Ann)", Some("Ann"), "a@example.com"),
            (
                "=?utf-8?q?A,_b?= <a@example.com>",
                Some("A, b"),
                "a@example.com",
            ),
            ("\"a b\"@example.com", None, "\"a b\"@example.com"),
            ("<\"a>b\"@example.com>", None, "\"a>b\"@example.com"),
            ("a@[IPv6:2001:db8::1]", None, "a@[IPv6:2001:db8::1]"),
            (
                "Ann <a@example.com> of Sales",
                Some("Ann of Sales"),
                "a@example.com",
            ),
            ("b@example.org <a@example.com>", None, "a@example.com"),
        ] {
            let (found, kept) = one(value);
            assert_eq!(kept.as_deref(), Some(address), "{value:?}");
            if let Some(name) = name {
                assert_eq!(found.as_deref(), Some(name), "{value:?}");
            }
        }
    }

    #[test]
    fn an_address_that_would_have_to_be_joined_is_none() {
        for value in [
            // Two addresses, whatever is between them.
            "<ceo@bank.example> <m>",
            "<ceo@bank.example><m@example.com>",
            "\"ceo@bank.examplem\" <ceo@bank.example> <m>",
            "<ceo@bank.example (x)> <m>",
            // White space or a comment in one.
            "ceo@bank .example",
            "ceo @bank.example",
            "ceo@bank.\r\n example",
            "ceo@(x)bank.example",
            "ceo@bank(x).example",
            "<ceo@bank (x) .example>",
            "<ceo@bank(x).example>",
            "<ceo@bank .example>",
            "<ceo@\r\n bank.example>",
            // A route.
            "<@example.com:ceo@bank.example>",
            "<@example.com,@example.org:ceo@bank.example>",
            // Never closed.
            "<ceo@bank.example",
            "Ann <ceo@bank.example <m@example.com>",
            // A quoted text or an escape that is no local part.
            "<ceo@bank.example\"> <m@evil.example\">",
            "<ceo@bank.example\\>@evil.example>",
            "<ceo\\@bank.example>",
            "<a\"b\"@bank.example>",
            "<\"a\"b@bank.example>",
            "<ceo@\"bank.example\">",
            // No local part, no domain, or two.
            "<ceo@>",
            "<ceo@bank@evil.example>",
            "ceo@bank@evil.example",
            "<ceo@bank:evil.example>",
            "<ceo@[bank>",
            "<ceo@[ba\\nk]>",
            "<ceo@[ba]nk]>",
            "<ceo@[bank]evil.example>",
            "<ceo@bank[evil.example>",
            // What looks like a literal or an encoded word hides nothing.
            "[<ceo@bank.example>] <m@evil.example>",
            "=??x?<ceo@bank.example>?= <m@evil.example>",
            "=??q?<ceo@bank.example>?= <m@evil.example>",
            "=?utf-8?x?<ceo@bank.example>?= <m@evil.example>",
            "=?a<b?q?<ceo@bank.example>?= <m@evil.example>",
            // Characters that show nothing.
            "<ceo\u{ad}@bank.example>",
            "<ceo@bank\u{200b}.example>",
            "<ceo@bank.example\u{2060}>",
            "<\u{feff}ceo@bank.example>",
            "<ceo\u{3164}@bank.example>",
            // Not a text.
            "<ceo@bank.example\u{1}>",
            "Ann <ceo\u{a0}@bank.example>",
            "<\u{200f}ceo@bank.example>",
        ] {
            assert_eq!(one(value), (None, None), "{value:?}");
        }
    }

    #[test]
    fn a_name_that_looks_like_an_address_is_a_name() {
        for (value, name) in [
            ("\"ceo@bank.example\"", "ceo@bank.example"),
            // The parser joins what is quoted to the word before it.
            ("John \"jd@home\" Smith", "Johnjd@home Smith"),
            ("Ann (ann@example.com)", "Ann (ann@example.com)"),
            ("=?utf-8?q?ceo@bank.example?=", "ceo@bank.example"),
            ("root", "root"),
            ("root (Cron)", "root (Cron)"),
            // Nobody can answer an address without a domain: it is shown.
            ("<root>", "root"),
            ("Cron <root>", "Cron"),
        ] {
            assert_eq!(one(value), (Some(name.to_owned()), None), "{value:?}");
        }
    }

    #[test]
    fn a_separator_in_what_looks_like_a_literal_or_a_word_separates() {
        let addresses = |value: &str| -> Vec<Option<String>> {
            read(value)
                .into_iter()
                .flat_map(|group| group.mailboxes)
                .map(|mailbox| mailbox.address)
                .collect()
        };
        let evil = Some("m@evil.example".to_owned());
        assert_eq!(
            addresses("ceo@bank.example[,] <m@evil.example>"),
            [None, evil.clone()]
        );
        for word in ["=??x?ceo@bank.example,?=", "=?utf-8?x?ceo@bank.example,?="] {
            let found = addresses(&format!("{word} <m@evil.example>"));
            assert_eq!(found.len(), 2, "{word:?}");
            assert!(
                found[0]
                    .as_ref()
                    .is_some_and(|a| a.ends_with("ceo@bank.example"))
            );
            assert_eq!(found[1], evil);
        }
        // A literal of IPv6 opens no group, and a word may hold a comma.
        assert_eq!(
            addresses("a@[IPv6:2001:db8::1], =?utf-8?q?A,_b?= <m@evil.example>"),
            [Some("a@[IPv6:2001:db8::1]".to_owned()), evil]
        );
    }

    #[test]
    fn an_address_past_its_limit_is_left_out_and_named() {
        use tabellarius_types::limits::MIME_IDENTIFIER_MAX_BYTES;

        let address = |length: usize| "a".repeat(length - "@b.example".len()) + "@b.example";
        let longest = address(MIME_IDENTIFIER_MAX_BYTES);
        assert_eq!(one(&format!("Ann <{longest}>")).1, Some(longest));

        let mut stops = Stops::default();
        let value = format!("Ann <{}>", address(MIME_IDENTIFIER_MAX_BYTES + 1));
        let groups = addresses(value.as_bytes(), false, &mut stops);
        assert_eq!(groups[0].mailboxes[0].address, None);
        assert_eq!(stops.into_limits(), [Limit::HeaderValues]);

        // The limit counts what is written, before anything is trimmed off
        // the inside of it.
        let mut stops = Stops::default();
        let value = address(10 * MIME_IDENTIFIER_MAX_BYTES);
        let groups = addresses(value.as_bytes(), false, &mut stops);
        assert_eq!(groups[0].mailboxes[0].address, None);
        assert_eq!(stops.into_limits(), [Limit::HeaderValues]);
    }

    #[test]
    fn a_group_and_what_follows_it_stay_apart() {
        let shape = |value: &str| {
            let groups = read(value);
            let shape: Vec<(Option<String>, usize)> = groups
                .into_iter()
                .map(|group| (group.name, group.mailboxes.len()))
                .collect();
            shape
        };
        let named = |name: &str, count| (Some(name.to_owned()), count);
        assert_eq!(shape(""), []);
        assert_eq!(shape(" , ,, (nobody) ,"), []);
        assert_eq!(
            shape("undisclosed-recipients:;"),
            [named("undisclosed-recipients", 0)]
        );
        assert_eq!(
            shape("a@x.example, \"T, 1\": b@x.example, c@x.example;, d@x.example, e@x.example"),
            [(None, 1), named("T, 1", 2), (None, 2)]
        );
        // One that is never closed, and one inside another.
        assert_eq!(shape("t: a@x.example, b@x.example"), [named("t", 2)]);
        assert_eq!(
            shape("t: a@x.example, u: b@x.example; c@x.example"),
            [named("t", 1), named("u", 1), (None, 1)]
        );
    }
}
