//! Message identifiers: `Message-ID`, `In-Reply-To`, `References` and
//! `Content-ID`.

use std::collections::VecDeque;

use tabellarius_types::limits::{MIME_IDENTIFIER_MAX_BYTES, MIME_IDENTIFIERS_MAX};

use crate::kept::{Stops, identifier};
use crate::message::Limit;
use crate::scan::Openings;

/// The identifiers of a raw header `value`, in order, without angle
/// brackets, comments and white space.
///
/// Old clients wrote words between the identifiers (RFC 5322, section 4.5.4),
/// and some write identifiers without angle brackets. A value with one
/// bracketed identifier gives the bracketed ones only; otherwise the words
/// with an `@` count, or the one word there is.
///
/// The value is read whole, in one pass, and never copied: of more than
/// [`MIME_IDENTIFIERS_MAX`], the first and the latest are kept.
pub(crate) fn identifiers(value: &[u8], stops: &mut Stops) -> Vec<String> {
    let found = Found::in_value(value);
    if !found.bracketed.is_empty() {
        return found.bracketed.into_identifiers(stops);
    }
    let mut bare = found.bare;
    if bare.is_empty() && found.words == 1 {
        bare.push(found.last_word);
    }
    bare.into_identifiers(stops)
}

/// The identifier of a raw header `value` that has one, `Message-ID` or
/// `Content-ID`: the first one between angle brackets. Without any, it is
/// the whole value, unless white space makes it something else.
pub(crate) fn identifier_of(value: &[u8], stops: &mut Stops) -> Option<String> {
    match Found::in_value(value).bracketed.first {
        Some(first) => normalized(first, stops),
        // One bracket alone is no part of an identifier.
        None if value.iter().any(|byte| b"<>".contains(byte)) => None,
        None => identifier(value, stops),
    }
}

/// What a value holds that may be an identifier.
#[derive(Default)]
struct Found<'x> {
    bracketed: Kept<'x>,
    /// The words with an `@`.
    bare: Kept<'x>,
    words: usize,
    last_word: &'x [u8],
}

impl<'x> Found<'x> {
    fn in_value(value: &'x [u8]) -> Self {
        let mut found = Self::default();
        let mut openings = Openings::default();
        let mut rest = value;
        while let Some((&first, tail)) = rest.split_first() {
            rest = match first {
                b'<' => {
                    let (identifier, after) = bracketed_identifier(tail);
                    found.bracketed.push(identifier);
                    after
                }
                b'(' => &rest[openings.after_comment(rest).unwrap_or(1)..],
                b'"' => &rest[openings.after_quoted(rest).unwrap_or(1)..],
                _ if separates(first) => tail,
                _ => {
                    let end = rest
                        .iter()
                        .position(|&byte| separates(byte))
                        .unwrap_or(rest.len());
                    let (word, after) = rest.split_at(end);
                    found.words += 1;
                    found.last_word = word;
                    if word.contains(&b'@') {
                        found.bare.push(word);
                    }
                    after
                }
            };
        }
        found
    }
}

/// Whether `byte` ends a word outside angle brackets.
fn separates(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'<' | b'>' | b'(' | b')' | b'"' | b',' | b';')
}

/// The identifier that starts after its `<`, and what follows it. One that
/// is never closed ends where the next one or a white space begins.
fn bracketed_identifier(text: &[u8]) -> (&[u8], &[u8]) {
    match text.iter().position(|byte| matches!(byte, b'<' | b'>')) {
        Some(end) if text[end] == b'>' => (&text[..end], &text[end + 1..]),
        _ => text.split_at(
            text.iter()
                .position(|&byte| byte == b'<' || byte.is_ascii_whitespace())
                .unwrap_or(text.len()),
        ),
    }
}

/// The first identifier found and the latest ones.
#[derive(Default)]
struct Kept<'x> {
    first: Option<&'x [u8]>,
    latest: VecDeque<&'x [u8]>,
    left_out: bool,
}

impl<'x> Kept<'x> {
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    fn push(&mut self, identifier: &'x [u8]) {
        if identifier.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        if self.first.is_none() {
            self.first = Some(identifier);
            return;
        }
        if self.latest.len() + 1 == MIME_IDENTIFIERS_MAX {
            self.latest.pop_front();
            self.left_out = true;
        }
        self.latest.push_back(identifier);
    }

    fn into_identifiers(self, stops: &mut Stops) -> Vec<String> {
        if self.left_out {
            stops.add(Limit::HeaderValues);
        }
        self.first
            .into_iter()
            .chain(self.latest)
            .filter_map(|raw| normalized(raw, stops))
            .collect()
    }
}

/// An identifier without the ASCII white space a fold leaves in it.
fn normalized(raw: &[u8], stops: &mut Stops) -> Option<String> {
    // One byte past the limit is enough to refuse it.
    let joined: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .take(MIME_IDENTIFIER_MAX_BYTES + 1)
        .collect();
    identifier(&joined, stops)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: &str) -> Vec<String> {
        let mut stops = Stops::default();
        let found = identifiers(value.as_bytes(), &mut stops);
        assert!(stops.into_limits().is_empty(), "{value:?}");
        found
    }

    #[test]
    fn identifiers_are_normalized() {
        for (value, expected) in [
            (" <a@example.com>\r\n", &["a@example.com"][..]),
            (
                "<a@example.com><b@example.com>",
                &["a@example.com", "b@example.com"],
            ),
            // Folded between identifiers and inside one.
            (
                "<a@example.com>\r\n\t<b@exam\r\n ple.com>",
                &["a@example.com", "b@example.com"],
            ),
            // Comments, one of them with an identifier and nested ones.
            (
                "(see <x@example.com> (and) \\) ) <a@example.com> (b)",
                &["a@example.com"],
            ),
            // Words around identifiers, as RFC 5322 section 4.5.4 has them.
            (
                "Your message of \"Mon, <x@example.com>\" <a@example.com>",
                &["a@example.com"],
            ),
            // No angle brackets.
            ("a@example.com", &["a@example.com"]),
            (
                "a@example.com, b@example.com",
                &["a@example.com", "b@example.com"],
            ),
            ("20261222.1", &["20261222.1"]),
            ("your message of today", &[]),
            // Never closed.
            ("<a@example.com", &["a@example.com"]),
            (
                "<a@example.com <b@example.com>",
                &["a@example.com", "b@example.com"],
            ),
            ("(open <a@example.com>", &["a@example.com"]),
            ("\"open <a@example.com>", &["a@example.com"]),
            ("", &[]),
            ("<>", &[]),
            ("< >", &[]),
        ] {
            assert_eq!(read(value), expected, "{value:?}");
        }
    }

    #[test]
    fn the_first_and_the_latest_of_many_identifiers_are_kept() {
        let name = |number: usize| format!("{number}@example.com");
        let value = |count: usize| {
            (0..count)
                .map(|number| format!("<{}>\r\n ", name(number)))
                .collect::<String>()
        };
        let full: Vec<String> = (0..MIME_IDENTIFIERS_MAX).map(name).collect();
        assert_eq!(read(&value(MIME_IDENTIFIERS_MAX)), full);

        let count = 5 * MIME_IDENTIFIERS_MAX;
        let mut stops = Stops::default();
        let kept = identifiers(value(count).as_bytes(), &mut stops);
        assert_eq!(kept.len(), MIME_IDENTIFIERS_MAX);
        assert_eq!(kept.first(), Some(&name(0)));
        let latest: Vec<String> = (count + 1 - MIME_IDENTIFIERS_MAX..count)
            .map(name)
            .collect();
        assert_eq!(kept[1..], latest);
        assert_eq!(stops.into_limits(), [Limit::HeaderValues]);
    }

    #[test]
    fn an_identifier_past_its_limit_is_left_out_whole() {
        let longest = "a".repeat(MIME_IDENTIFIER_MAX_BYTES);
        assert_eq!(read(&format!("<{longest}>")), [longest.as_str()]);

        let mut stops = Stops::default();
        let value = format!("<a@example.com> <{}> <b@example.com>", "a".repeat(10_000));
        assert_eq!(
            identifiers(value.as_bytes(), &mut stops),
            ["a@example.com", "b@example.com"]
        );
        assert_eq!(stops.into_limits(), [Limit::HeaderValues]);
    }

    #[test]
    fn the_one_identifier_of_a_header_is_bracketed_or_the_whole_value() {
        for (value, expected) in [
            (" <a@example.com>\r\n", Some("a@example.com")),
            ("<a@example.com> <b@example.com>", Some("a@example.com")),
            (
                "(<x@example.com>) id <a@example.com>",
                Some("a@example.com"),
            ),
            (" a@example.com\r\n", Some("a@example.com")),
            ("20261222.1", Some("20261222.1")),
            ("a@example.com;b", Some("a@example.com;b")),
            ("a@example.com, b@example.com", None),
            ("a@example.com (x)", None),
            ("your message", None),
            // One that is refused is not replaced by the text around it.
            ("<a\u{a0}b@example.com>", None),
            ("<>", None),
            ("", None),
        ] {
            let found = identifier_of(value.as_bytes(), &mut Stops::default());
            assert_eq!(found.as_deref(), expected, "{value:?}");
        }
    }
}
