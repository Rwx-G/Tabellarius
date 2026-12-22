//! What is kept of a text of a message: one safe line, within a limit.

use std::collections::BTreeSet;

use tabellarius_types::limits::{MIME_IDENTIFIER_MAX_BYTES, MIME_TEXT_MAX_BYTES};
use tabellarius_types::text::{is_one_line, one_line, shows_nothing};

use crate::message::Limit;

/// The limits reached so far.
#[derive(Debug, Default)]
pub(crate) struct Stops(BTreeSet<Limit>);

impl Stops {
    pub(crate) fn add(&mut self, limit: Limit) {
        self.0.insert(limit);
    }

    pub(crate) fn into_limits(self) -> Vec<Limit> {
        self.0.into_iter().collect()
    }
}

/// The end of a file name that stays when it is cut: its extension says what
/// the file is.
const FILE_NAME_END: usize = 64;

/// A text to show: cut at [`MIME_TEXT_MAX_BYTES`].
pub(crate) fn text(decoded: &str, stops: &mut Stops) -> String {
    let mut kept = one_line(decoded).trim().to_owned();
    if kept.len() > MIME_TEXT_MAX_BYTES {
        stops.add(Limit::HeaderValues);
        kept.truncate(kept.floor_char_boundary(MIME_TEXT_MAX_BYTES));
    }
    kept
}

/// The name of a file: cut before its end, which stays.
pub(crate) fn file_name(decoded: &str, stops: &mut Stops) -> String {
    let name = one_line(decoded);
    let name = name.trim();
    if name.len() <= MIME_TEXT_MAX_BYTES {
        return name.to_owned();
    }
    stops.add(Limit::HeaderValues);
    let end = &name[name.ceil_char_boundary(name.len() - FILE_NAME_END)..];
    let start = &name[..name.floor_char_boundary(MIME_TEXT_MAX_BYTES - end.len())];
    format!("{start}{end}")
}

/// Whether `written` is a text to compare as it is: UTF-8 without a control
/// character, one that shows nothing, or white space but the ASCII space.
pub(crate) fn is_exact(written: &[u8]) -> bool {
    std::str::from_utf8(written).is_ok_and(|text| {
        is_one_line(text)
            && !text.chars().any(|character| {
                shows_nothing(character) || character.is_whitespace() && character != ' '
            })
    })
}

/// An identifier as it is `written`. `None` when it is empty, longer than
/// [`MIME_IDENTIFIER_MAX_BYTES`] or not a text to compare: altered, it could
/// become equal to another one.
pub(crate) fn identifier(written: &[u8], stops: &mut Stops) -> Option<String> {
    address(written, stops).filter(|identifier| !identifier.contains(' '))
}

/// An address as it is `written`, on the terms of [`identifier`]. It may
/// hold a space, between quotes.
pub(crate) fn address(written: &[u8], stops: &mut Stops) -> Option<String> {
    let written = written.trim_ascii();
    if written.len() > MIME_IDENTIFIER_MAX_BYTES {
        stops.add(Limit::HeaderValues);
        return None;
    }
    if written.is_empty() || !is_exact(written) {
        return None;
    }
    String::from_utf8(written.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_past_its_limit_is_cut_between_two_characters() {
        let mut stops = Stops::default();
        let longest = "a".repeat(MIME_TEXT_MAX_BYTES);
        assert_eq!(text(&longest, &mut stops), longest);
        assert!(stops.0.is_empty());

        let wide = format!("a{}", "\u{e9}".repeat(MIME_TEXT_MAX_BYTES));
        let cut = text(&wide, &mut stops);
        assert!(wide.starts_with(&cut));
        assert_eq!(cut.len(), MIME_TEXT_MAX_BYTES - 1);
        assert_eq!(stops.into_limits(), [Limit::HeaderValues]);
    }

    #[test]
    fn a_file_name_that_is_cut_keeps_its_extension() {
        let mut stops = Stops::default();
        let longest = format!("{}.pdf", "a".repeat(MIME_TEXT_MAX_BYTES - 4));
        assert_eq!(file_name(&longest, &mut stops), longest);
        assert!(stops.0.is_empty());

        let name = format!("{}.pdf", "\u{e9}".repeat(MIME_TEXT_MAX_BYTES));
        let cut = file_name(&name, &mut stops);
        assert!(cut.ends_with("\u{e9}.pdf"));
        assert!((MIME_TEXT_MAX_BYTES - 3..=MIME_TEXT_MAX_BYTES).contains(&cut.len()));
        assert_eq!(stops.into_limits(), [Limit::HeaderValues]);
    }

    #[test]
    fn an_identifier_is_kept_as_it_is_or_not_at_all() {
        let mut stops = Stops::default();
        let longest = "a".repeat(MIME_IDENTIFIER_MAX_BYTES);
        for written in [" a@b ", "caf\u{e9}@b", &longest] {
            assert_eq!(
                identifier(written.as_bytes(), &mut stops).as_deref(),
                Some(written.trim_ascii())
            );
        }
        for written in [
            &b""[..],
            b"a b",
            b"a\0b",
            b"a\xffb",
            "\u{a0}a@b".as_bytes(),
            "a@b\u{3000}".as_bytes(),
            "a\u{200f}@b".as_bytes(),
            "a\u{202e}@b".as_bytes(),
            "a\u{200b}@b".as_bytes(),
        ] {
            assert_eq!(identifier(written, &mut stops), None, "{written:?}");
        }
        assert!(stops.0.is_empty());
        let long = "a".repeat(MIME_IDENTIFIER_MAX_BYTES + 1);
        assert_eq!(identifier(long.as_bytes(), &mut stops), None);
        assert_eq!(stops.into_limits(), [Limit::HeaderValues]);
    }
}
