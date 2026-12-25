//! The parameters of `Content-Type` and `Content-Disposition`, read here
//! when the charset they name matters.
//!
//! The parser decodes a parameter in the charset it names (RFC 2231), and
//! what that gives cannot be undone. So a file name is read from what is
//! written, by the rules of the parser, and decoded by [`charset`]. The tests
//! compare the texts with those of the parser on random parameters, so which
//! charset a parameter names has one answer, whatever stands around it. Two
//! rules are not those of the parser: an escape that is none leaves the
//! others ([`unescaped`]), and a later section names no charset ([`read`]).
//!
//! A boundary and a `charset` are those of the parser. Whether they depend on
//! a charset is asked of the parser itself, with others named:
//! [`depends_on_a_charset`] and [`not_lost`].
//!
//! Encoded words (RFC 2047) have no place in a parameter, and many senders
//! put them there. Words in a row are one text, as they are in a subject.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

use mail_parser::HeaderForm;
use tabellarius_types::limits::{MIME_HEADER_VALUE_MAX_BYTES, MIME_TEXT_MAX_BYTES};

use crate::charset;
use crate::scan::Openings;
use crate::words::{Word, from_hex};

/// The bytes decoded of one name: several for each of those that are kept.
pub(crate) const DECODED_MAX_BYTES: usize = 16 * MIME_TEXT_MAX_BYTES;

/// One parameter as it is written.
pub(crate) enum Parameter<'n, 'x> {
    Value {
        /// Its name, in lower case, without what stands around it.
        name: &'n [u8],
        value: &'x [u8],
        is_quoted: bool,
    },
    /// Text after the end of a quoted value, in lower case.
    Rest(&'n [u8]),
}

/// A parameter, or one of the sections it is cut in (RFC 2231).
#[derive(Clone, Copy)]
pub(crate) struct Section<'x> {
    /// `None` for one that is not cut.
    pub(crate) number: Option<u32>,
    /// Whether it has escapes, and may name a charset.
    is_encoded: bool,
    value: &'x [u8],
    is_quoted: bool,
}

impl<'x> Section<'x> {
    /// `form` is what the name has after that of the parameter: `*0*` for
    /// instance. What follows its second `*` is not read.
    pub(crate) fn of(form: &[u8], value: &'x [u8], is_quoted: bool) -> Self {
        let mut stars = form.split(|&byte| byte == b'*').skip(1);
        let number = stars.next();
        Self {
            number: number
                // A sign is a number for `parse`, and none in a header.
                .filter(|number| number.iter().all(u8::is_ascii_digit))
                .and_then(|number| std::str::from_utf8(number).ok())
                .and_then(|number| number.parse().ok()),
            is_encoded: stars.next().is_some() || number.is_some_and(<[u8]>::is_empty),
            value,
            is_quoted,
        }
    }

    /// Whether it has the two apostrophes that end a charset and a language.
    /// One alone is that of a word.
    fn names_a_charset(&self) -> bool {
        let apostrophes = self.value.iter().filter(|&&byte| byte == b'\'');
        self.is_encoded && apostrophes.count() >= 2
    }
}

/// The sections of one name after the other.
#[derive(Default)]
pub(crate) struct Sections<'x> {
    open: Vec<Section<'x>>,
    numbers: BTreeSet<u32>,
}

impl<'x> Sections<'x> {
    /// Adds a section, and gives those of a name that ends before it or
    /// with it.
    pub(crate) fn add(&mut self, section: Section<'x>) -> Vec<Section<'x>> {
        let Some(number) = section.number else {
            return vec![section];
        };
        // Two sections with one number are of two names.
        let ended = if self.numbers.contains(&number) {
            self.end()
        } else {
            Vec::new()
        };
        self.numbers.insert(number);
        self.open.push(section);
        ended
    }

    pub(crate) fn end(&mut self) -> Vec<Section<'x>> {
        self.numbers.clear();
        std::mem::take(&mut self.open)
    }
}

/// What is read of a parameter.
pub(crate) struct Reading {
    pub(crate) text: String,
    /// Whether the middle of it is missing.
    pub(crate) is_cut: bool,
    /// Whether another reader may take another text from the same sections.
    pub(crate) is_disputed: bool,
}

/// The text `sections` hold together. A value without quotes is taken as it
/// is, each character for itself.
pub(crate) fn read(mut sections: Vec<Section<'_>>) -> Reading {
    sections.sort_by_key(|section| section.number);
    // Some readers stop where a number is missing.
    let has_gap = sections
        .iter()
        .zip(0..)
        .any(|(section, place)| section.number.is_some_and(|number| number != place));
    // Some look for a charset in each section.
    let names_another = sections.iter().skip(1).any(Section::names_a_charset);
    // The charset is in the first section alone (RFC 2231, section 4.1): an
    // apostrophe in the next ones is text.
    let mut may_name = true;
    let values = sections.into_iter().map(|section| {
        let value = Value::of(section, may_name);
        may_name &= !section.is_encoded;
        value
    });
    let values: Vec<_> = values.collect();
    // Some decode a charset that is not decoded here, and to some what
    // stands for one and is none is a part of the text.
    let mut labels = values.iter().filter_map(|value| value.label.as_deref());
    let names_unknown = labels.any(|label| !label.is_empty() && !charset::is_decoded(label));
    let mut is_cut = false;
    let text = join(values, |label, bytes| {
        if bytes.len() > DECODED_MAX_BYTES {
            is_cut = true;
            charset::ends(label, bytes, DECODED_MAX_BYTES / 2).into()
        } else {
            charset::text(label, bytes)
        }
    });
    // Some end a text at a NUL.
    let is_disputed = has_gap
        || names_another
        || names_unknown
        || text.contains('\0')
        || holds_a_word(text.as_bytes());
    Reading {
        text,
        is_cut,
        is_disputed,
    }
}

/// Whether a `text` that was read still holds what looks like an encoded
/// word: one that does not decode, or that stands where the parser takes
/// none. Other readers may decode it, or a part of it.
fn holds_a_word(text: &[u8]) -> bool {
    let mut rest = text;
    while let Some(start) = rest.windows(2).position(|pair| pair == b"=?") {
        rest = &rest[start + 2..];
        let ends_label = |byte: &u8| *byte == b'?' || byte.is_ascii_whitespace();
        let Some(label) = rest.iter().position(ends_label) else {
            return false;
        };
        if label > 0
            && let [b'?', b'b' | b'B' | b'q' | b'Q', b'?', encoded @ ..] = &rest[label..]
        {
            return encoded.windows(2).any(|pair| pair == b"?=");
        }
    }
    false
}

/// The text of the parameter called `name` in a raw `value` of
/// `Content-Type`, as the parser has it.
fn parsed(value: &[u8], name: &str) -> Option<String> {
    let parsed = HeaderForm::ContentType.parse(value);
    let text = parsed.value().as_content_type()?.attribute(name)?;
    Some(text.to_owned())
}

/// The same text when the parser takes the charsets it does not decode for
/// ones nobody knows. What charset it takes may come from another parameter,
/// when they are not well written, so it is the parser that is asked.
pub(crate) fn not_lost(value: &[u8], name: &str) -> Option<String> {
    /// What makes such a label one nobody knows, after it.
    const MARK: &str = "-not-decoded";
    let marked = with_labels(value, |label| {
        charset::is_undecoded(label).then(|| [label, MARK.as_bytes()].concat().into())
    });
    // A label in the text itself has the mark too.
    Some(parsed(&marked, name)?.replace(MARK, ""))
}

/// Whether the parser would have another text for the parameter called
/// `name` in a raw `value` if nobody knew the charsets of several bytes that
/// are named in it. Then readers do not agree on that text, and it may be
/// one they lose. A `value` that is too long to be parsed twice more may be
/// one.
pub(crate) fn depends_on_a_charset(value: &[u8], name: &str) -> bool {
    /// Names no charset, and is no longer than any that does.
    const UNKNOWN: &[u8] = b"x";
    let unknown = |value| {
        with_labels(value, |label| {
            charset::is_of_several_bytes(label).then_some(UNKNOWN.into())
        })
    };
    let Cow::Owned(others) = unknown(value) else {
        return false;
    };
    if value.len() > MIME_HEADER_VALUE_MAX_BYTES {
        return true;
    }
    let others = parsed(&others, name);
    let known = with_labels(value, |label| {
        Some(charset::alias(label)?.as_bytes().into())
    });
    let known = parsed(&known, name);
    // A label in the text itself is another one now.
    known != others
        && known.as_deref().map(str::as_bytes).map(unknown).as_deref()
            != others.as_deref().map(str::as_bytes)
}

/// `value` with what `other` gives in the place of each word that may be the
/// name of a charset.
fn with_labels<'x>(
    value: &'x [u8],
    other: impl Fn(&'x [u8]) -> Option<Cow<'x, [u8]>>,
) -> Cow<'x, [u8]> {
    let mut changed = Vec::new();
    let mut copied = 0;
    let mut start = 0;
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    for word in value.split(|byte| !is_name(byte)) {
        let end = start + word.len();
        if let Some(other) = other(word) {
            changed.extend_from_slice(&value[copied..start]);
            changed.extend_from_slice(&other);
            copied = end;
        }
        start = end + 1;
    }
    if copied == 0 {
        return Cow::Borrowed(value);
    }
    changed.extend_from_slice(&value[copied..]);
    Cow::Owned(changed)
}

/// Calls `each` for the parameters in a raw `value`, until it says `false`.
///
/// Blanks, comments, quotes and backslashes around a name are left out, and
/// a parameter may follow another without a semicolon, as the parser has it.
/// A quote opens at the start of a value alone, and only one that is closed.
pub(crate) fn parameters<'x>(value: &'x [u8], mut each: impl FnMut(Parameter<'_, 'x>) -> bool) {
    let mut openings = Openings::default();
    let mut name: Vec<u8> = Vec::new();
    // Whether a blank follows the name: what comes next is another word.
    let mut is_over = false;
    let mut at = 0;
    while let Some(&byte) = value.get(at) {
        match byte {
            b'=' if !name.is_empty() => {
                let start = at + 1 + blanks(&value[at + 1..]);
                let quoted = value[start..]
                    .starts_with(b"\"")
                    .then(|| openings.after_quoted(&value[start..]))
                    .flatten();
                let end = start + quoted.unwrap_or_else(|| unquoted(&value[start..]));
                let written = match quoted {
                    Some(_) => &value[start + 1..end - 1],
                    None => value[start..end].trim_ascii_end(),
                };
                if !each(Parameter::Value {
                    name: &name,
                    value: written,
                    is_quoted: quoted.is_some(),
                }) {
                    return;
                }
                name.clear();
                at = end;
                continue;
            }
            b';' => {
                if !name.is_empty() && !each(Parameter::Rest(&name)) {
                    return;
                }
                name.clear();
            }
            b'(' => {
                is_over = true;
                at += openings.after_comment(&value[at..]).unwrap_or(1);
                continue;
            }
            b'"' | b'\\' => {}
            _ if byte.is_ascii_whitespace() => is_over = true,
            _ => {
                if is_over && byte != b'*' && name.last() != Some(&b'*') {
                    name.clear();
                }
                is_over = false;
                name.push(byte.to_ascii_lowercase());
            }
        }
        at += 1;
    }
    if !name.is_empty() {
        each(Parameter::Rest(&name));
    }
}

fn blanks(text: &[u8]) -> usize {
    text.iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count()
}

/// The length of the value without quotes that starts `text`: up to a
/// semicolon, or to a line that holds another parameter.
fn unquoted(text: &[u8]) -> usize {
    let mut at = 0;
    loop {
        let rest = &text[at..];
        let ends = |byte: &u8| matches!(byte, b';' | b'\n');
        let Some(end) = rest.iter().position(ends) else {
            return text.len();
        };
        at += end;
        if text[at] == b';' {
            return at;
        }
        let next = &text[at + 1..];
        let line = &next[..next.iter().position(ends).unwrap_or(next.len())];
        if line.contains(&b'=') {
            return at;
        }
        at += 1;
    }
}

/// Joins `values` by their numbers. The escapes of those in a row are decoded
/// together, since a character may be cut between two, in the one charset the
/// first that names any gives.
fn join(
    mut values: Vec<Value>,
    mut decode: impl for<'x> FnMut(&[u8], &'x [u8]) -> Cow<'x, str>,
) -> String {
    let label = values.iter_mut().find_map(|value| value.label.take());
    let label = label.unwrap_or_default();
    let mut text = String::new();
    let mut run = Vec::new();
    for value in values {
        if value.is_encoded {
            let bytes = unescaped(value.text.into_bytes());
            if run.is_empty() {
                run = bytes;
            } else {
                run.extend(bytes);
            }
        } else {
            if !run.is_empty() {
                text.push_str(&decode(&label, &std::mem::take(&mut run)));
            }
            text.push_str(&value.text);
        }
    }
    text.push_str(&decode(&label, &run));
    text
}

/// The bytes that `escaped` stands for, `%41` for instance. An escape that is
/// none stays as it is written, and hides no other one. One that is cut at
/// the end is left out.
fn unescaped(mut escaped: Vec<u8>) -> Vec<u8> {
    let mut kept = 0;
    let mut at = 0;
    while at < escaped.len() {
        let mut byte = escaped[at];
        at += 1;
        if byte == b'%' {
            let rest = &escaped[at..];
            if is_cut_escape(rest) {
                break;
            }
            if let Some(escape) = rest.get(..2).and_then(from_hex) {
                byte = escape;
                at += 2;
            }
        }
        escaped[kept] = byte;
        kept += 1;
    }
    escaped.truncate(kept);
    escaped
}

/// Whether `rest`, which ends a text, is the start of what follows the `%` of
/// an escape.
fn is_cut_escape(rest: &[u8]) -> bool {
    match rest {
        [] => true,
        [digit] => digit.is_ascii_hexdigit(),
        _ => false,
    }
}

/// What is written in one value, with the encoded words decoded and the
/// escapes of an extended parameter still there.
struct Value {
    is_encoded: bool,
    /// The charset an extended parameter names.
    label: Option<Vec<u8>>,
    text: String,
}

impl Value {
    fn of(section: Section<'_>, may_name: bool) -> Self {
        let written = if section.is_quoted {
            section.value.into()
        } else {
            as_it_is(section.value)
        };
        let (label, text) = Reader::of(&written).read(section.is_encoded && may_name);
        Self {
            is_encoded: section.is_encoded,
            label: label.map(<[u8]>::to_vec),
            text,
        }
    }
}

/// A value without quotes as it is written between them: on one line, each
/// character for itself.
fn as_it_is(value: &[u8]) -> Cow<'_, [u8]> {
    let mut quoted = Vec::new();
    let is_other = |byte: &u8| matches!(byte, b'\r' | b'\n' | b'"' | b'\\');
    if !value.iter().any(is_other) {
        return value.into();
    }
    for &byte in value {
        match byte {
            b'\r' | b'\n' => {}
            b'"' | b'\\' => quoted.extend([b'\\', byte]),
            _ => quoted.push(byte),
        }
    }
    quoted.into()
}

/// Reads what is written between two quotes by the rules of the parser.
struct Reader<'x> {
    written: &'x [u8],
    text: String,
    /// What is read and not taken yet: the charset, the language or the text
    /// up to the next word or backslash.
    token: Option<Range<usize>>,
    /// Encoded words in a row, in one charset.
    words: Option<(&'x [u8], Vec<u8>)>,
}

impl<'x> Reader<'x> {
    fn of(written: &'x [u8]) -> Self {
        Self {
            written,
            text: String::new(),
            token: None,
            words: None,
        }
    }

    /// The charset the value names, when it `may_name` one, and its text.
    fn read(mut self, may_name: bool) -> (Option<&'x [u8]>, String) {
        let mut label = None;
        let mut apostrophes = if may_name { 0 } else { 2 };
        // Whether an encoded word may start here.
        let mut is_start = true;
        let mut is_escaped = false;
        let mut is_folded = false;
        let mut at = 0;
        while let Some(&byte) = self.written.get(at) {
            let place = at;
            at += 1;
            match byte {
                b' ' | b'\t' => {
                    is_start = true;
                    self.extend(place);
                    continue;
                }
                b'\r' => continue,
                b'\n' => {
                    // The blank after it is part of the fold.
                    is_folded = true;
                    at += 1;
                    continue;
                }
                b'\\' if !is_escaped => {
                    // A carriage return before it is part of the text.
                    if let Some(token) = &mut self.token {
                        token.end = place;
                    }
                    self.end_token();
                    is_escaped = true;
                    is_start = true;
                    continue;
                }
                b'\'' if !is_escaped && apostrophes < 2 => {
                    // Two of them end the charset and the language. An empty
                    // charset leaves its place to the language.
                    apostrophes += 1;
                    if let Some(token) = self.token.take() {
                        self.end_words();
                        label.get_or_insert(&self.written[token]);
                        is_start = true;
                    }
                    continue;
                }
                b'=' if is_start => {
                    if let Some(word) = Word::at_start_of(&self.written[place..]) {
                        at = place + word.length;
                        self.add_word(word);
                        continue;
                    }
                }
                _ => {}
            }
            is_escaped = false;
            is_start = false;
            self.extend(place);
        }
        // Only the last token is without its line breaks.
        if is_folded && let Some(token) = self.token.take() {
            self.end_words();
            let mut last = self.written[token].to_vec();
            last.retain(|byte| !matches!(byte, b'\r' | b'\n'));
            self.text.push_str(&String::from_utf8_lossy(&last));
        }
        self.end_token();
        self.end_words();
        (label, self.text)
    }

    fn extend(&mut self, place: usize) {
        let start = self.token.as_ref().map_or(place, |token| token.start);
        self.token = Some(start..place + 1);
    }

    /// Takes the token for text.
    fn end_token(&mut self) {
        if let Some(token) = self.token.take() {
            self.end_words();
            let token = String::from_utf8_lossy(&self.written[token]);
            self.text.push_str(&token);
        }
    }

    fn add_word(&mut self, word: Word<'x>) {
        let is_blank = |token: &Range<usize>| self.written[token.clone()].trim_ascii().is_empty();
        if self.words.is_some() && self.token.as_ref().is_some_and(is_blank) {
            // White space between two words is none.
            self.token = None;
        }
        self.end_token();
        match &mut self.words {
            Some((label, bytes)) if label.eq_ignore_ascii_case(word.label) => {
                bytes.extend(word.bytes);
            }
            _ => {
                self.end_words();
                self.words = Some((word.label, word.bytes));
            }
        }
    }

    fn end_words(&mut self) {
        if let Some((label, bytes)) = self.words.take() {
            self.text.push_str(&charset::text(label, &bytes));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::{Choice, replaced};
    use crate::hostile::{FORMS, STARTS, TEXTS, WORDS, list};

    /// The value of one parameter, with one encoded word at most: the parser
    /// does not join those in a row.
    fn value(choice: &mut Choice) -> Vec<u8> {
        [
            choice.of(STARTS),
            &choice.row(TEXTS, 4),
            choice.of(WORDS),
            &choice.row(TEXTS, 3),
        ]
        .concat()
    }

    /// Whether each `%` of `text` starts an escape, whole or cut at the end.
    fn escapes_well(text: &[u8]) -> bool {
        (1..=text.len())
            .filter(|&at| text[at - 1] == b'%')
            .all(|at| {
                let digits = text[at..].get(..2);
                is_cut_escape(&text[at..]) || digits.and_then(from_hex).is_some()
            })
    }

    #[test]
    fn a_parameter_is_what_it_is_for_the_parser() {
        let mut choice = Choice(0x2545_f491_4f6c_dd1d);
        let mut decoded = 0;
        for _ in 0..200_000 {
            let label = choice.of(&[b"utf-8", b"koi8-r", b"gb2312", b"x-unknown", b"utf-7"]);
            let mut written = b"x/x".to_vec();
            let mut values = Vec::new();
            for _ in 0..1 + choice.below(3) {
                let value = replaced(&value(&mut choice), b"LABEL", label);
                values.push((choice.of(FORMS), value));
            }
            let mut sections = Sections::default();
            let mut is_one = true;
            for (place, (form, value)) in values.iter().enumerate() {
                let section = Section::of(form, value, true);
                // An empty one is none for the parser, which takes the next
                // one for it.
                is_one &= !Value::of(section, true).text.is_empty();
                let ended = sections.add(section);
                is_one &= ended.is_empty() || values.len() == 1;
                is_one &= section.number.is_some() || place == 0;
                written.extend([&b"; a"[..], form, b"=\"", value, b"\""].concat());
                if values.len() == 1 && !ended.is_empty() {
                    sections.open = ended;
                }
            }
            if !is_one {
                continue;
            }
            // It takes a charset from any section, and no escape of one where
            // another is none.
            let mut sections = sections.end();
            sections.sort_by_key(|section| section.number);
            let values = sections.into_iter().map(|section| {
                let mut value = Value::of(section, true);
                value.is_encoded &= escapes_well(value.text.as_bytes());
                value
            });
            // Whether a line break stays may depend on the section before,
            // and none is shown.
            let shown = |text: String| text.replace(['\r', '\n'], "");
            assert_eq!(
                Some(shown(join(values.collect(), charset::text))),
                parsed(&written, "a").map(shown),
                "{:?}",
                String::from_utf8_lossy(&written)
            );
            decoded += 1;
        }
        assert!(decoded > 50_000, "{decoded}");
    }

    /// Some of a list of parameters are called `boundary`.
    const NAMES: &[&[u8]] = &[b"boundary", b"Boundary", b"boundary ", b"x", b"name"];

    fn field(choice: &mut Choice, texts: &[&[u8]], is_valid: bool) -> Vec<u8> {
        [
            &b"multipart/mixed; "[..],
            &list(choice, NAMES, texts, is_valid),
        ]
        .concat()
    }

    /// The same field with both labels as `label`, read, with the label a mark
    /// again.
    fn boundary_of(field: &[u8], label: &[u8]) -> Option<String> {
        let written = replaced(&replaced(field, b"BOUNDARY", label), b"OTHER", label);
        let boundary = parsed(&written, "boundary")?;
        let marked = replaced(boundary.as_bytes(), label, b"LABEL");
        String::from_utf8(marked).ok()
    }

    /// A boundary that is another one with a label the parser misreads than
    /// with one it reads is told. It is not told for a label that is somewhere
    /// else.
    #[test]
    fn a_boundary_is_never_misread_in_silence() {
        // They start alike: the parser sorts sections with one number by
        // their text.
        const SAME: &[(&[u8], &[u8])] = &[
            (b"iso-2022-kr", b"iso-unknown"),
            (b"replacement", b"r-unknown"),
            (b"iso-2022-jp-ms", b"iso-2022-jp"),
        ];
        let texts = [TEXTS, &[b"%1B%28I1", b"%1B%24BI%3D"]].concat();
        let mut choice = Choice(0x2545_f491_4f6c_dd1d);
        let (mut told, mut others) = (0, 0);
        for _ in 0..100_000 {
            let is_valid = choice.below(2) == 0;
            let field = field(&mut choice, &texts, is_valid);
            let (label, known) = SAME[choice.below(SAME.len())];
            let Some(boundary) = boundary_of(&field, label) else {
                continue;
            };
            let is_told = |boundary_label| {
                let written = replaced(&field, b"BOUNDARY", boundary_label);
                let written = replaced(&written, b"OTHER", label);
                depends_on_a_charset(&written, "boundary")
            };
            let shown = String::from_utf8_lossy(&field);
            if boundary_of(&field, known).as_ref() != Some(&boundary) {
                assert!(is_told(label), "{shown:?} {boundary:?}");
                told += 1;
            }
            let elsewhere = replaced(&field, b"BOUNDARY", b"utf-8");
            // The parser takes the parameter after an empty one for it.
            let mut has_empty = false;
            parameters(&elsewhere, |parameter| {
                if let Parameter::Value { name, value, .. } = parameter {
                    let form = name.iter().position(|&byte| byte == b'*');
                    let form = &name[form.unwrap_or(name.len())..];
                    let value = Value::of(Section::of(form, value, true), true);
                    has_empty |= value.text.is_empty();
                }
                true
            });
            if is_valid
                && !has_empty
                && boundary_of(&elsewhere, known) == boundary_of(&elsewhere, label)
            {
                assert!(!is_told(b"utf-8"), "{shown:?}");
                others += 1;
            }
        }
        assert!(told > 10_000 && others > 10_000, "{told} {others}");
    }

    /// The same for a mark of UTF-16 after another charset.
    #[test]
    fn a_boundary_after_a_mark_of_utf_16_is_told() {
        const MARKED: &[&[u8]] = &[
            b"%FF%FE", b"%FE%FF", b"%FF", b"%FEb%00", b"b%00", b"b", b"%00b",
        ];
        let mut choice = Choice(0x2545_f491_4f6c_dd1d);
        let mut told = 0;
        for _ in 0..100_000 {
            let field = field(&mut choice, MARKED, false);
            let field = replaced(&field, b"OTHER", b"utf-8");
            let Some(boundary) = boundary_of(&field, b"gb2312") else {
                continue;
            };
            // Each byte is a character there, the ones of a mark too.
            let bytes = boundary_of(&field, b"koi8-r").unwrap_or_default();
            let is_marked = ["\u{42a}\u{427}", "\u{427}\u{42a}"]
                .iter()
                .any(|mark| bytes.contains(mark));
            if is_marked && !boundary.contains(char::REPLACEMENT_CHARACTER) {
                let written = replaced(&field, b"BOUNDARY", b"gb2312");
                let shown = String::from_utf8_lossy(&field);
                assert!(
                    depends_on_a_charset(&written, "boundary"),
                    "{shown:?} {boundary:?}"
                );
                told += 1;
            }
        }
        assert!(told > 1_000, "{told}");
    }

    /// What is read of the parameters called `a`, which are one, in a list
    /// of no others.
    fn one(value: &str) -> String {
        let mut open = Sections::default();
        let mut names = Vec::new();
        parameters(value.as_bytes(), |parameter| {
            if let Parameter::Value {
                name,
                value,
                is_quoted,
            } = parameter
            {
                names.push(open.add(Section::of(&name[1..], value, is_quoted)));
            }
            true
        });
        names.push(open.end());
        names.retain(|sections| !sections.is_empty());
        assert_eq!(names.len(), 1, "{value:?}");
        read(names.remove(0)).text
    }

    #[test]
    fn a_text_in_a_charset_that_is_not_decoded_is_not_lost() {
        for (value, text) in [
            ("a*=iso-2022-kr''shift_jis", "shift_jis"),
            ("a=\"=?HZ-GB-2312?q?shift=5Fjis?=\"", "shift_jis"),
            ("a*=replacement''replacement", "replacement"),
        ] {
            let value = format!("x/x; {value}");
            let read = not_lost(value.as_bytes(), "a");
            assert_eq!(read.as_deref(), Some(text), "{value:?}");
        }
    }

    #[test]
    fn the_charset_of_a_parameter_is_found_where_the_parser_finds_it() {
        for label in ["iso-2022-kr", "ISO-2022-CN", "replacement"] {
            for value in [
                // An ordinary fold, a carriage return, the place of the
                // language, the text started again by a backslash.
                format!("a*=\"\r\n {label}''evil%2Eexe\""),
                format!("a*=\"\r{label}''evil%2Eexe\""),
                format!("a*='{label}'evil%2Eexe"),
                format!("a*0*='{label}'evil; a*1*=%2Eexe"),
                // Names of sections that are not valid.
                format!("a*0*x={label}''evil%2Eexe"),
                format!("a**0={label}''evil%2Eexe"),
            ] {
                assert_eq!(one(&value), "evil.exe", "{value:?}");
            }
            let value = format!("a*=\"x\\{label}''evil%2Eexe\"");
            assert_eq!(one(&value), "xevil.exe");
        }
        // Each letter after a backslash: the text up to the last one.
        assert_eq!(one("a*=\"hz\\-gb-2312''a\""), "hza");
        assert_eq!(one("a*=\"iso-2022\\-kr''evil%2Eexe\""), "iso-2022evil.exe");
    }

    #[test]
    fn a_text_that_names_no_charset_is_not_changed() {
        for (value, text) in [
            (
                "a*0*=utf-8''the%20; a*1*=replacement's%20list.txt",
                "the replacement's list.txt",
            ),
            ("a=\"iso-2022-kr'a.txt\"", "iso-2022-kr'a.txt"),
            (
                "a=\"x=?iso-2022-kr?q?evil=2Eexe?=\"",
                "x=?iso-2022-kr?q?evil=2Eexe?=",
            ),
            ("a*=''%EF%BF%BD.replacement''", "\u{fffd}.replacement''"),
        ] {
            assert_eq!(one(value), text, "{value:?}");
        }
    }

    #[test]
    fn an_escape_that_is_none_hides_no_other_one() {
        for (value, text) in [
            ("a*=utf-8''%zz.%65xe", "%zz.exe"),
            ("a*=utf-8''100%.%65xe", "100%.exe"),
            ("a*=utf-8''%%65%%", "%e%"),
            ("a*=utf-8''%C3%zz%A9", "\u{fffd}%zz\u{fffd}"),
            ("a*0*=utf-8''%zz; a*1*=.%65xe", "%zz.exe"),
            // One that is cut at the end is left out.
            ("a*=utf-8''%zz%65%", "%zze"),
            ("a*=utf-8''%zz%65%4", "%zze"),
            ("a*=utf-8''%zz%65%z", "%zze%z"),
            // There are none in a plain one.
            ("a=\"%zz.%65xe\"", "%zz.%65xe"),
        ] {
            assert_eq!(one(value), text, "{value:?}");
        }
    }

    #[test]
    fn a_mark_of_utf_16_is_read_in_the_charset_that_is_named() {
        for mark in ["%FF%FE", "%FE%FF"] {
            for value in [
                format!("a*=gb2312''{mark}%20invoice1%2Eexe"),
                format!("a*0*=gb2312''{mark}; a*1*=%20invoice1%2Eexe"),
                format!(
                    "a*0*=gb2312''{}; a*1*={}%20invoice1%2Eexe",
                    &mark[..3],
                    &mark[3..]
                ),
                format!("a==?gb2312?q?{}_invoice1=2Eexe?=", mark.replace('%', "=")),
            ] {
                let read = one(&value);
                assert!(read.starts_with('\u{fffd}'), "{value:?} {read:?}");
                assert!(read.ends_with(" invoice1.exe"), "{value:?} {read:?}");
            }
        }
        let wide = one("a*=gb2312''%FF%FEe%00.%00e%00x%00e%00");
        assert_ne!(wide, "e.exe");
        assert!(wide.ends_with("\0.\0e\0x\0e\0"), "{wide:?}");
        // It is one there.
        assert_eq!(one("a*=utf-16''%FF%FEe%00.%00"), "e.");
    }

    #[test]
    fn encoded_words_in_a_row_are_one_text() {
        for (value, text) in [
            // A character cut in two, then two whole ones.
            (
                "a=\"=?shift_jis?b?lQ==?= =?shift_jis?b?XA==?=.txt\"",
                "\u{8868}.txt",
            ),
            (
                "a==?shift_jis?b?lVw=?= =?SHIFT_JIS?b?lVw=?=.txt",
                "\u{8868}\u{8868}.txt",
            ),
            (
                "a=\"=?utf-8?b?6KE=?=\r\n =?utf-8?b?qA==?=.txt\"",
                "\u{8868}.txt",
            ),
            (
                "a==?utf-8?q?=E8=A1=A8?= \t=?utf-8?q?=E8=A1=A8?=.txt",
                "\u{8868}\u{8868}.txt",
            ),
            ("a=\"=?utf-8?q?a?==?koi8-r?q?b?= =?utf-8?q?c?=\"", "abc"),
            // A space beside plain text, or in a word, was written.
            (
                "a=\"the =?utf-8?q?a?= =?utf-8?q?b_?= c.txt\"",
                "the ab  c.txt",
            ),
            ("a=\"=?utf-8?q?a?= \\\"=?utf-8?q?b?=\"", "a \"=?utf-8?q?b?="),
            // ISO-2022-JP goes on in the next word of the same name.
            (
                "a=\"=?iso-2022-jp?q?=1B$BI?= =?iso-2022-jp?q?=3D=1B(B.txt?=\"",
                "\u{8868}.txt",
            ),
        ] {
            assert_eq!(one(value), text, "{value:?}");
        }
    }
}
