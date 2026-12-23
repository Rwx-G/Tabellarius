//! Encoded words (RFC 2047), as the parser finds them.
//!
//! The parser decodes the words of a subject and of a name. Those it would
//! misread are written again for it in UTF-8, and nothing else is touched.
//! So what is a word here has to be one for the parser, no more and no less:
//! the tests compare both on random values.

use std::borrow::Cow;
use std::ops::Range;

use mail_parser::Encoding;

use crate::charset;
use crate::scan::Openings;

/// One encoded word, decoded.
pub(crate) struct Word<'x> {
    /// The charset as it is written, without the language after it.
    pub(crate) label: &'x [u8],
    pub(crate) bytes: Vec<u8>,
    /// How long it is as it is written.
    pub(crate) length: usize,
}

impl<'x> Word<'x> {
    /// The word that starts `text`. `None` when the parser takes it for
    /// text.
    pub(crate) fn at_start_of(text: &'x [u8]) -> Option<Self> {
        /// As far as the parser looks for the end of a label, and of what is
        /// encoded with the two characters that end it.
        const LONGEST: usize = 998;
        let inner = text.strip_prefix(b"=?")?;
        let label_end = inner
            .iter()
            .take(LONGEST)
            .position(|byte| !byte.is_ascii_graphic() || *byte == b'?')?;
        let (label, rest) = inner.split_at(label_end);
        let label = label.split(|&byte| byte == b'*').next()?;
        let [b'?', encoding, b'?', encoded @ ..] = rest else {
            return None;
        };
        let end = encoded
            .windows(2)
            .take(LONGEST)
            .position(|pair| pair == b"?=")?;
        let bytes = match encoding {
            _ if label.is_empty() => None,
            b'b' | b'B' => match Encoding::Base64.decode_checked(&encoded[..end]) {
                (decoded, false) => Some(decoded.into_owned()),
                _ => None,
            },
            b'q' | b'Q' => decoded_q(&encoded[..end]),
            _ => None,
        }?;
        Some(Self {
            label,
            bytes,
            length: text.len() - encoded.len() + end + b"?=".len(),
        })
    }
}

/// `None` when an escape is none. Folds are left out.
fn decoded_q(encoded: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut at = 0;
    while let Some(&byte) = encoded.get(at) {
        at += 1;
        match byte {
            b'=' => {
                decoded.push(from_hex(encoded.get(at..at + 2)?)?);
                at += 2;
            }
            b'_' => decoded.push(b' '),
            b'\r' => {}
            b'\n' => {
                at += encoded[at..]
                    .iter()
                    .take_while(|&&byte| is_blank(byte))
                    .count()
            }
            _ => decoded.push(byte),
        }
    }
    Some(decoded)
}

/// The byte that two digits write.
pub(crate) fn from_hex(digits: &[u8]) -> Option<u8> {
    digits.iter().try_fold(0, |byte, &digit| {
        let digit = u8::try_from(char::from(digit).to_digit(16)?).ok()?;
        Some(byte << 4 | digit)
    })
}

pub(crate) fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// The value of a subject, with the words the parser would misread in
/// UTF-8.
pub(crate) fn readable_text(value: &[u8]) -> Cow<'_, [u8]> {
    readable(value, |rest| {
        if rest[0].is_ascii_whitespace() {
            Place::Between
        } else {
            Place::Start
        }
    })
}

/// The same for the name of a person or of a group, where a word is one only
/// at the start of a token.
pub(crate) fn readable_name(value: &[u8]) -> Cow<'_, [u8]> {
    let mut tokens = Tokens::default();
    readable(value, move |rest| tokens.next(rest))
}

/// What a byte is that is in no word.
enum Place {
    /// White space, which is not shown between two words.
    Between,
    /// A word may start there.
    Start,
    Text,
}

/// Words the parser joins before it decodes them, since a character may be
/// cut between two.
struct Run<'x> {
    label: &'x [u8],
    bytes: Vec<u8>,
    range: Range<usize>,
}

/// `place` is given what is left of the value, at each byte in no word.
fn readable(value: &[u8], mut place: impl FnMut(&[u8]) -> Place) -> Cow<'_, [u8]> {
    let mut readable = Vec::new();
    let mut copied = 0;
    let mut end = |run: Option<Run<'_>>| {
        if let Some(run) = run.filter(|run| charset::is_misread(run.label, &run.bytes)) {
            readable.extend_from_slice(&value[copied..run.range.start]);
            write(&mut readable, &charset::text(run.label, &run.bytes));
            copied = run.range.end;
        }
    };
    let mut run: Option<Run<'_>> = None;
    let mut at = 0;
    while at < value.len() {
        let place = place(&value[at..]);
        let word = match place {
            Place::Start => Word::at_start_of(&value[at..]),
            Place::Between | Place::Text => None,
        };
        let Some(word) = word else {
            if !matches!(place, Place::Between) {
                end(run.take());
            }
            at += 1;
            continue;
        };
        let range = at..at + word.length;
        at = range.end;
        match &mut run {
            Some(run) if run.label.eq_ignore_ascii_case(word.label) => {
                run.bytes.extend(word.bytes);
                run.range.end = range.end;
            }
            _ => end(run.replace(Run {
                label: word.label,
                bytes: word.bytes,
                range,
            })),
        }
    }
    end(run);
    if copied == 0 {
        return Cow::Borrowed(value);
    }
    readable.extend_from_slice(&value[copied..]);
    Cow::Owned(readable)
}

/// Writes `text` in words with nothing between them, which the parser joins
/// wherever they are.
fn write(to: &mut Vec<u8>, text: &str) {
    /// Little enough for the length of a word when each byte is escaped.
    const BYTES: usize = 250;
    // A word that shows nothing still parts what is around it.
    let mut rest = text.as_bytes();
    loop {
        let (start, after) = rest.split_at(rest.len().min(BYTES));
        to.extend_from_slice(b"=?utf-8?q?");
        for &byte in start {
            if byte.is_ascii_alphanumeric() {
                to.push(byte);
            } else {
                to.extend_from_slice(format!("={byte:02X}").as_bytes());
            }
        }
        to.extend_from_slice(b"?=");
        rest = after;
        if rest.is_empty() {
            return;
        }
    }
}

/// Where a token starts in a list of addresses, for the parser.
#[derive(Default)]
struct Tokens {
    state: State,
    /// How many comments are open.
    comments: usize,
    in_token: bool,
    is_escaped: bool,
    /// Whether the last byte was a line end, whose blank is no other one.
    is_folded: bool,
    /// The bytes to come of a quoted local part.
    quoted: usize,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Name,
    Quote,
    Angle,
}

impl Tokens {
    fn next(&mut self, rest: &[u8]) -> Place {
        if self.quoted > 0 {
            self.quoted -= 1;
            return Place::Text;
        }
        let byte = rest[0];
        let in_quote = self.state == State::Quote && self.comments == 0;
        let is_folded = std::mem::take(&mut self.is_folded);
        match byte {
            b'\r' => {
                self.is_folded = is_folded;
                return Place::Between;
            }
            b'\n' => {
                self.in_token = false;
                self.is_folded = !in_quote;
                return Place::Between;
            }
            b' ' | b'\t' => {
                self.in_token = false;
                self.is_escaped &= is_folded;
                return if in_quote {
                    Place::Text
                } else {
                    Place::Between
                };
            }
            _ => {}
        }
        // A backslash hides neither of these from the parser, and goes on
        // to what follows them.
        let is_always_one = self.comments == 0
            && match self.state {
                State::Name => matches!(byte, b',' | b';' | b'<'),
                State::Quote => false,
                State::Angle => byte == b'>',
            };
        if self.is_escaped && !is_always_one {
            self.is_escaped = false;
            self.in_token = true;
            return Place::Text;
        }
        if byte == b'\\' {
            self.in_token = false;
            self.is_escaped = true;
            return Place::Text;
        }
        if rest.starts_with(b"=?") && !self.in_token {
            return Place::Start;
        }
        self.in_token = !self.ends_token(byte, rest);
        Place::Text
    }

    /// Whether `byte` stands between two tokens.
    fn ends_token(&mut self, byte: u8, rest: &[u8]) -> bool {
        match (self.state, byte) {
            _ if self.comments > 0 => {
                match byte {
                    b'(' => self.comments += 1,
                    b')' => self.comments -= 1,
                    _ => {}
                }
                self.comments == 0
            }
            (State::Name | State::Angle, b'(') => {
                self.comments = 1;
                true
            }
            (State::Name, b'"') => {
                if let Some(end) = quoted_local_part(rest) {
                    self.quoted = end;
                    return false;
                }
                self.state = State::Quote;
                true
            }
            (State::Quote, b'"') | (State::Angle, b'>') => {
                self.state = State::Name;
                true
            }
            (State::Name, b'<') => {
                self.state = State::Angle;
                true
            }
            (State::Name, b',' | b':' | b';') => true,
            _ => false,
        }
    }
}

/// How many bytes follow the quote that starts `text`, up to the one that
/// ends it, when an `@` comes next. None has a line end in it.
fn quoted_local_part(text: &[u8]) -> Option<usize> {
    let end = Openings::default().after_quoted(text)?;
    let is_one = text.get(end) == Some(&b'@') && !text[..end].contains(&b'\n');
    is_one.then_some(end - 1)
}

#[cfg(test)]
mod tests {
    use mail_parser::HeaderForm;

    use super::*;
    use crate::choice::{Choice, replaced};

    /// What words are made of, whole ones and broken ones, and what is around
    /// them. The label is a mark, so that others take its place.
    const PIECES: &[&[u8]] = &[
        b"=?LABEL?q?a=41_?=",
        b"=?LABEL?Q?b?=",
        b"=?LABEL*en?b?Yg==?=",
        b"=?LABEL?B?Y=g?=",
        b"=?LABEL?b?*?=",
        b"=?LABEL?q?=4?=",
        b"=?LABEL?q?=zz?=",
        b"=?LABEL?x?a?=",
        b"=?LABEL?q??=",
        b"=?LABEL?q?a\r\n b(,;<\"?=",
        b"=?utf-8?q?c?=",
        b"=?koi8-r?b?ZA==?=",
        b"=?*en?q?a?=",
        b"=?LABEL",
        b"LABEL",
        b"=?",
        b"?=",
        b"?q?",
        b"=",
        b"?",
        b"a",
        b" ",
        b"  ",
        b"\t",
        b"\r\n ",
        b"\n\t",
        b"\r",
        b"\\",
        b"\"",
        b"\"a\"@",
        b"(",
        b")",
        b"<",
        b">",
        b",",
        b";",
        b":",
        b"@",
        b"\xc3\xa9",
        b"\xff",
        b"\x1b",
    ];

    /// Labels that are read here and not by the parser, with one that gives
    /// the same text in both.
    const SAME: &[(&[u8], &[u8])] = &[
        (b"iso-2022-kr", b"x-unknown"),
        (b"Replacement", b"x-unknown"),
        (b"cp932", b"shift_jis"),
        (b"ISO-2022-JP-MS", b"iso-2022-jp"),
    ];

    /// The parser reads what is written again as it reads the same value
    /// with labels it knows how to read, so every word is one for both and
    /// what is no word stays as it is.
    #[test]
    fn the_words_are_those_of_the_parser() {
        type Readable = for<'x> fn(&'x [u8]) -> Cow<'x, [u8]>;
        let forms: [(HeaderForm, Readable); 2] = [
            (HeaderForm::Text, readable_text),
            (HeaderForm::Addresses, readable_name),
        ];
        let mut choice = Choice(0x2545_f491_4f6c_dd1d);
        let mut changed = 0;
        for _ in 0..200_000 {
            let value = choice.row(PIECES, 9);
            let (label, known) = SAME[choice.below(SAME.len())];
            let with = |label| replaced(&value, b"LABEL", label);
            for (form, readable) in forms {
                let shown = |value: &[u8], label: &[u8]| {
                    let parsed = format!("{:?}", form.parse(value).value());
                    replaced(parsed.as_bytes(), label, b"LABEL")
                };
                let written = with(label);
                let readable = readable(&written);
                assert_eq!(
                    String::from_utf8_lossy(&shown(&readable, label)),
                    String::from_utf8_lossy(&shown(&with(known), known)),
                    "{:?}",
                    String::from_utf8_lossy(&written)
                );
                changed += usize::from(matches!(readable, Cow::Owned(_)));
            }
        }
        assert!(changed > 10_000, "{changed}");
    }

    #[test]
    fn a_long_word_is_written_in_several() {
        let kanji = b"\x95\x5c".repeat(400);
        let escaped: String = kanji.iter().map(|byte| format!("={byte:02X}")).collect();
        let words: Vec<String> = escaped
            .as_bytes()
            .chunks(900)
            .map(|part| format!("=?cp932?q?{}?=", String::from_utf8_lossy(part)))
            .collect();
        let value = words.join(" ");
        for (form, readable) in [
            (HeaderForm::Text, readable_text(value.as_bytes())),
            (HeaderForm::Text, readable_name(value.as_bytes())),
        ] {
            let parsed = form.parse(&readable);
            assert_eq!(parsed.value().as_text(), Some(&*"\u{8868}".repeat(400)));
        }
    }
}
