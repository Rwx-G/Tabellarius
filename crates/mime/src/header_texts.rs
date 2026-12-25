//! The texts of the headers of any name, which nothing keeps.

use mail_parser::HeaderForm;
use tabellarius_types::limits::{MIME_HEADER_BLOCK_MAX_BYTES, MIME_HEADER_VALUE_MAX_BYTES};
use tabellarius_types::text::{on_one_line, searched};

use crate::words::readable_text;

/// The values of the headers `name` at the top of the message that starts
/// with `bytes`, decoded and on one line, in their order: what a search reads
/// of them, without the characters that show nothing. The case of the name
/// does not matter. An empty header gives an empty text.
///
/// The first [`MIME_HEADER_BLOCK_MAX_BYTES`] are read, and
/// [`MIME_HEADER_VALUE_MAX_BYTES`] of each value. `bytes` may end anywhere
/// after the header.
///
/// ```
/// use tabellarius_mime::header_texts;
///
/// let mail = b"X-Tag: =?utf-8?q?caf=C3=A9?=\r\n au lait\r\nx-tag:\r\n\r\nX-Tag: body";
/// assert_eq!(header_texts(mail, "X-TAG"), ["caf\u{e9} au lait", ""]);
/// ```
pub fn header_texts(bytes: &[u8], name: &str) -> Vec<String> {
    let block = &bytes[..bytes.len().min(MIME_HEADER_BLOCK_MAX_BYTES)];
    let mut texts = Vec::new();
    let mut rest = block;
    while let Some((field, after)) = next_field(rest) {
        rest = after;
        let Some(colon) = field.iter().position(|&byte| byte == b':') else {
            continue;
        };
        if field[..colon]
            .trim_ascii_end()
            .eq_ignore_ascii_case(name.as_bytes())
        {
            texts.push(text(&field[colon + 1..]));
        }
    }
    texts
}

/// The next field of a header with the lines that continue it, and what
/// follows. `None` at the empty line that ends the header, or at the end.
pub(crate) fn next_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if bytes.is_empty() || bytes.starts_with(b"\n") || bytes.starts_with(b"\r\n") {
        return None;
    }
    let mut end = 0;
    loop {
        let line = bytes[end..].iter().position(|&byte| byte == b'\n');
        end = line.map_or(bytes.len(), |at| end + at + 1);
        if !matches!(bytes.get(end), Some(b' ' | b'\t')) {
            return Some(bytes.split_at(end));
        }
    }
}

fn text(value: &[u8]) -> String {
    let value = &value[..value.len().min(MIME_HEADER_VALUE_MAX_BYTES)];
    let value = readable_text(value);
    let parsed = HeaderForm::Text.parse(&value);
    let decoded = parsed.value().as_text().unwrap_or_default();
    let line: String = decoded
        .chars()
        .filter_map(|character| searched(character).and_then(on_one_line))
        .collect();
    line.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_headers_of_a_name_are_found_up_to_the_end_of_the_header() {
        let mail = b"List-Id: one\nX: \nlist-id : two\n\tthree\nno colon\n\nList-Id: body\n";
        assert_eq!(header_texts(mail, "list-id"), ["one", "two three"]);
        assert_eq!(header_texts(mail, "x"), [""]);
        assert_eq!(header_texts(mail, "no colon"), Vec::<String>::new());
        assert_eq!(header_texts(b"", "x"), Vec::<String>::new());
        assert_eq!(header_texts(b"X: a", "x"), ["a"]);
    }

    #[test]
    fn a_word_is_whole_whatever_shows_nothing_in_it() {
        let mail = "X: in\u{202e}vo\u{ad}ice\n\n";
        assert_eq!(header_texts(mail.as_bytes(), "X"), ["invoice"]);
    }

    #[test]
    fn a_header_past_the_limits_is_cut() {
        let long = "a".repeat(MIME_HEADER_VALUE_MAX_BYTES + 1);
        let mail = format!("X: {long}\n\n");
        // The space after the colon counts.
        let read = &header_texts(mail.as_bytes(), "X")[0];
        assert_eq!(read.len(), MIME_HEADER_VALUE_MAX_BYTES - 1);

        let filler =
            format!("Y: {}\n", "a".repeat(996)).repeat(MIME_HEADER_BLOCK_MAX_BYTES / 1_000);
        let mail = format!("{filler}{filler}X: a\n\n");
        assert_eq!(header_texts(mail.as_bytes(), "X"), Vec::<String>::new());
    }
}
