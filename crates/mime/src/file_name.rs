//! The name a part gives its file.

use mail_parser::HeaderForm;
use tabellarius_types::limits::MIME_TEXT_MAX_BYTES;

use crate::kept::{self, Stops};
use crate::message::{FileName, Limit};
use crate::read::PARAMETERS_READ;
use crate::scan::Openings;

/// The bytes read of one name as it is written: several for each of those
/// that are kept, since an encoded one is longer.
const WRITTEN_MAX_BYTES: usize = 16 * MIME_TEXT_MAX_BYTES;

/// The file name in the raw values of `Content-Disposition` and
/// `Content-Type`, and whether another reader may take a different one.
///
/// The first of `filename*`, `filename`, `name*` and `name` that is not
/// blank counts: the encoded form is the one the sender means when both are
/// there (RFC 6266, section 4.3).
///
/// Readers do not agree on headers that are not valid, so a name is found
/// wherever one of them may see it, and it is told when they may see several.
/// Each name is given to the parser alone: it would join the sections of one
/// to the text of the other, and miss those a comment or a quote is beside.
pub(crate) fn file_name(
    disposition: Option<&[u8]>,
    media_type: Option<&[u8]>,
    stops: &mut Stops,
) -> (Option<FileName>, bool) {
    let mut first = None;
    let mut differ = false;
    for (value, name) in [(disposition, "filename"), (media_type, "name")] {
        let mut found = Found::of(name);
        parameters(value.unwrap_or_default(), |parameter| {
            found.take(parameter, stops)
        });
        found.end_sections(stops);
        differ |= found.differ;
        for name in [found.encoded, found.plain].into_iter().flatten() {
            match &first {
                Some(first) => differ |= *first != name,
                None => first = Some(name),
            }
        }
    }
    (first.map(FileName), differ)
}

/// One parameter as it is written.
enum Parameter<'x> {
    Value {
        /// Its name, in lower case, without what stands around it.
        name: &'x [u8],
        value: &'x [u8],
        is_quoted: bool,
    },
    /// Text after the end of a quoted value.
    Rest,
}

/// The names one header gives a file.
struct Found {
    name: &'static str,
    /// The first of each kind that is not blank.
    encoded: Option<String>,
    plain: Option<String>,
    differ: bool,
    /// The sections of the name that is being read (RFC 2231), as the parser
    /// takes them, and their numbers.
    sections: Vec<u8>,
    numbers: Vec<u32>,
    count: usize,
    /// Whether the last parameter was a name between quotes.
    was_quoted_name: bool,
}

impl Found {
    fn of(name: &'static str) -> Self {
        Self {
            name,
            encoded: None,
            plain: None,
            differ: false,
            sections: Vec::new(),
            numbers: Vec::new(),
            count: 0,
            was_quoted_name: false,
        }
    }

    /// `false` when there are more names than are read.
    fn take(&mut self, parameter: Parameter<'_>, stops: &mut Stops) -> bool {
        let was_quoted_name = std::mem::take(&mut self.was_quoted_name);
        let Parameter::Value {
            name,
            value,
            is_quoted,
        } = parameter
        else {
            self.differ |= was_quoted_name;
            return true;
        };
        let form = match name.strip_prefix(self.name.as_bytes()) {
            Some(form) if form.is_empty() || form[0] == b'*' => form,
            _ => return true,
        };
        if self.count == PARAMETERS_READ {
            stops.add(Limit::HeaderValues);
            return false;
        }
        self.count += 1;
        self.was_quoted_name = is_quoted;
        // Where a value without quotes ends is not agreed on.
        self.differ |= !is_quoted
            && value
                .iter()
                .any(|byte| byte.is_ascii_whitespace() || *byte == b'(');
        match section(form) {
            Some(number) => {
                // Two sections with one number are of two names.
                if self.numbers.contains(&number) {
                    self.end_sections(stops);
                }
                self.numbers.push(number);
                if self.sections.len() + value.len() > WRITTEN_MAX_BYTES {
                    stops.add(Limit::HeaderValues);
                } else {
                    write(&mut self.sections, self.name, form, value, is_quoted);
                }
            }
            None => {
                let mut written = Vec::new();
                match value.len().checked_sub(WRITTEN_MAX_BYTES) {
                    None | Some(0) => write(&mut written, self.name, form, value, is_quoted),
                    Some(_) => {
                        // Its end stays, with the extension.
                        stops.add(Limit::HeaderValues);
                        let half = WRITTEN_MAX_BYTES / 2;
                        let mut start = &value[..half];
                        // An escape cut in two would leave them all as
                        // they are.
                        if let Some(cut) = start[half - 2..].iter().position(|&byte| byte == b'%') {
                            start = &start[..half - 2 + cut];
                        }
                        let ends = [start, &value[value.len() - half..]].concat();
                        write(&mut written, self.name, form, &ends, is_quoted);
                    }
                }
                let found = self.read(&written, stops);
                self.add(found, !form.is_empty());
            }
        }
        true
    }

    fn end_sections(&mut self, stops: &mut Stops) {
        self.numbers.clear();
        let sections = std::mem::take(&mut self.sections);
        if !sections.is_empty() {
            let found = self.read(&sections, stops);
            self.add(found, true);
        }
    }

    fn read(&self, parameters: &[u8], stops: &mut Stops) -> Option<String> {
        let value = [b"x/x", parameters].concat();
        let parsed = HeaderForm::ContentType.parse(&value);
        let parsed = parsed.value().as_content_type()?;
        Some(kept::file_name(parsed.attribute(self.name)?, stops)).filter(|name| !name.is_empty())
    }

    fn add(&mut self, found: Option<String>, is_encoded: bool) {
        let Some(found) = found else {
            return;
        };
        let known = [&self.encoded, &self.plain].into_iter().flatten().next();
        self.differ |= known.is_some_and(|known| *known != found);
        let first = if is_encoded {
            &mut self.encoded
        } else {
            &mut self.plain
        };
        first.get_or_insert(found);
    }
}

/// The number in the `form` of a name, what follows it, when the parameter
/// is a section: `*1` or `*1*`.
fn section(form: &[u8]) -> Option<u32> {
    let digits = form.strip_prefix(b"*")?;
    let digits = digits.strip_suffix(b"*").unwrap_or(digits);
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Writes one parameter as the parser reads it without a doubt: between
/// quotes, and a value without any on one line, each character as it is.
fn write(to: &mut Vec<u8>, name: &str, form: &[u8], value: &[u8], is_quoted: bool) {
    to.push(b';');
    to.extend_from_slice(name.as_bytes());
    to.extend_from_slice(form);
    to.extend_from_slice(b"=\"");
    if is_quoted {
        to.extend_from_slice(value);
    } else {
        for &byte in value {
            match byte {
                b'\r' | b'\n' => {}
                b'"' | b'\\' => to.extend([b'\\', byte]),
                _ => to.push(byte),
            }
        }
    }
    to.push(b'"');
}

/// Calls `each` for the parameters in a raw `value`, until it says `false`.
///
/// Blanks, comments, quotes and backslashes around a name are left out, and
/// a parameter may follow another without a semicolon, as the parser has it.
/// A quote opens at the start of a value alone, and only one that is closed.
fn parameters(value: &[u8], mut each: impl FnMut(Parameter<'_>) -> bool) {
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
                if !name.is_empty() && !each(Parameter::Rest) {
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
        each(Parameter::Rest);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn read(disposition: &str, media_type: &str) -> (Option<String>, bool) {
        let mut stops = Stops::default();
        let (name, differ) = file_name(
            Some(disposition.as_bytes()),
            Some(media_type.as_bytes()),
            &mut stops,
        );
        assert_eq!(stops.into_limits(), []);
        (name.map(|name| name.0), differ)
    }

    #[test]
    fn the_first_name_that_is_not_blank_counts() {
        const TYPE: &str = "a/b; name=d; name*=utf-8''c";
        for (disposition, media_type, name, differ) in [
            (
                "attachment; filename=b; filename*=utf-8''a",
                TYPE,
                "a",
                true,
            ),
            ("attachment; filename=b", TYPE, "b", true),
            ("attachment", TYPE, "c", true),
            ("attachment", "a/b; name=d", "d", false),
            ("attachment; filename=\"\"", "a/b; name=d", "d", false),
            (
                "attachment; filename*=utf-8''%20",
                "a/b; name=d",
                "d",
                false,
            ),
            ("attachment; filename=d", "a/b; name=d", "d", false),
            ("attachment; FileName = \"a;b\"", "a/b", "a;b", false),
            ("attachment; filename=a; filename=b", "a/b", "a", true),
            // Sections, in any order, are one name. The parser alone would
            // join them to the other one.
            (
                "attachment; filename*1=b.txt; filename=x.exe; filename*0=a",
                "a/b",
                "ab.txt",
                true,
            ),
            // One in a quoted text or in a comment is none.
            (
                "attachment; x=\"; filename=a\"; filename=b",
                "a/b",
                "b",
                false,
            ),
            ("attachment (; filename=a); filename=b", "a/b", "b", false),
            // Every one of several is compared.
            (
                "attachment; filename*=utf-8''a.txt; filename*=utf-8''b.exe",
                "a/b",
                "a.txt",
                true,
            ),
            (
                "attachment; filename*0=a.txt; filename*0=b.exe",
                "a/b",
                "a.txt",
                true,
            ),
            // A quote opens at the start of a value alone.
            (
                "attachment; filename=x\"; filename=evil.exe; y=\"z",
                "a/b",
                "x\"",
                true,
            ),
            (
                "attachment; x=\"; filename=evil.exe",
                "a/b",
                "evil.exe",
                false,
            ),
            // What is around a name does not hide it.
            (
                "attachment; (x) filename=evil.exe",
                "a/b",
                "evil.exe",
                false,
            ),
            (
                "attachment; \"filename\"=evil.exe",
                "a/b",
                "evil.exe",
                false,
            ),
            (
                "attachment; filename (x) = evil.exe",
                "a/b",
                "evil.exe",
                false,
            ),
            ("attachment; \\filename=evil.exe", "a/b", "evil.exe", false),
            ("attachment; x filename=evil.exe", "a/b", "evil.exe", false),
            (
                "attachment; x=a\r\n filename=evil.exe",
                "a/b",
                "evil.exe",
                false,
            ),
            (
                "attachment; x=\"a\" filename=evil.exe",
                "a/b",
                "evil.exe",
                false,
            ),
            (
                "attachment;\r\n\tfilename\r\n =evil.exe",
                "a/b",
                "evil.exe",
                false,
            ),
            // One that readers cut in different places.
            (
                "attachment; filename=my file.pdf",
                "a/b",
                "my file.pdf",
                true,
            ),
            (
                "attachment; filename=my long\r\n file.pdf; x=y",
                "a/b",
                "my long file.pdf",
                true,
            ),
            (
                "attachment; filename=evil.exe(x).txt",
                "a/b",
                "evil.exe(x).txt",
                true,
            ),
            ("attachment; filename=\"a.txt\".exe", "a/b", "a.txt", true),
            (
                "attachment; filename=\"a (1).txt\"",
                "a/b",
                "a (1).txt",
                false,
            ),
            ("attachment; filename=\"a.txt\" (x)", "a/b", "a.txt", false),
            (
                "attachment; filename=C:\\dir\\a.txt",
                "a/b",
                "C:\\dir\\a.txt",
                false,
            ),
        ] {
            assert_eq!(
                read(disposition, media_type),
                (Some(name.to_owned()), differ),
                "{disposition:?} {media_type:?}"
            );
        }
        assert_eq!(read("attachment", "a/b"), (None, false));
        assert_eq!(read("attachment; filenames=a", "a/b"), (None, false));
        assert_eq!(read("", ""), (None, false));
    }

    /// What is read of a disposition, and whether a limit was reached.
    fn read_start(disposition: &str) -> (Option<String>, bool) {
        let mut stops = Stops::default();
        let (name, _) = file_name(Some(disposition.as_bytes()), None, &mut stops);
        let is_stopped = stops.into_limits() == [Limit::HeaderValues];
        (name.map(|name| name.0), is_stopped)
    }

    #[test]
    fn names_are_read_as_far_as_their_limits() {
        let many = |count: usize| "; filename=a".repeat(count);
        let name = Some("a".to_owned());
        assert_eq!(read_start(&many(PARAMETERS_READ)), (name.clone(), false));
        assert_eq!(read_start(&many(PARAMETERS_READ + 1)), (name, true));

        // Marks of direction are read and not kept, so what is kept is
        // short.
        let marks = "%E2%80%8E".repeat(WRITTEN_MAX_BYTES / 9);
        let start = "; filename*=utf-8''";
        for before in ["", "a", "ab"] {
            let (name, is_stopped) = read_start(&format!("{start}{before}{marks}.pdf"));
            let name = name.expect("a name");
            assert!(name.ends_with(".pdf") && !name.contains('%'), "{name:?}");
            assert!(is_stopped);
        }
        let start = "; filename*0*=utf-8''";
        let whole = format!("{start}{marks}; filename*1=a");
        assert_eq!(read_start(&whole), (None, true));
        let marks = &marks[..marks.len() / 2 / 9 * 9];
        assert_eq!(
            read_start(&format!("{start}{marks}; filename*1=a")),
            (Some("a".to_owned()), false)
        );
    }
}
