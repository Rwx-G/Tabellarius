//! The name a part gives its file.

use crate::file::{FileNames, compressed_extension, cut_extensions, known_extension};
use crate::kept::{self, Stops};
use crate::message::{FileName, Limit};
use crate::parameters::{self, Parameter, Section, Sections, parameters};
use crate::read::PARAMETERS_READ;
use crate::words::Word;

/// The file name in the raw values of every `Content-Disposition` and every
/// `Content-Type` of a part, the ones that count at the end, whether another
/// reader may take a different one, and what all of them end with.
///
/// The first of `filename*`, `filename`, `name*` and `name` that is not
/// blank counts: the encoded form is the one the sender means when both are
/// there (RFC 6266, section 4.3).
///
/// Readers do not agree on headers that are not valid, so a name is found
/// wherever one of them may see it, and it is told when they may see several.
/// Each name is read alone: the parser would join the sections of one to the
/// text of the other, and miss those a comment or a quote is beside.
pub(crate) fn file_name(
    dispositions: &[&[u8]],
    media_types: &[&[u8]],
    stops: &mut Stops,
) -> (Option<FileName>, bool, FileNames) {
    let mut first = None;
    let mut differ = false;
    let mut names = FileNames::default();
    // A reader may go by a header that does not count here.
    let mut headers = Vec::new();
    for (values, name) in [(dispositions, "filename"), (media_types, "name")] {
        let values = values.iter().rev().enumerate();
        headers.extend(values.map(|(place, value)| (place > 0, *value, name)));
    }
    headers.sort_by_key(|(is_other, ..)| *is_other);
    for (is_other, value, name) in headers {
        let mut found = Found::of(name);
        parameters(value, |parameter| found.take(parameter, stops));
        found.end(stops);
        differ |= found.differ;
        names.ends.append(&mut found.names.ends);
        names.cut_ends.append(&mut found.names.cut_ends);
        names.compressed.append(&mut found.names.compressed);
        for name in [found.encoded, found.plain].into_iter().flatten() {
            match &first {
                Some(first) => differ |= *first != name,
                None => {
                    differ |= is_other;
                    first = Some(name);
                }
            }
        }
    }
    (first.map(FileName), differ, names)
}

/// The names one header gives a file.
struct Found<'x> {
    name: &'static str,
    /// The first of each kind that is not blank.
    encoded: Option<String>,
    plain: Option<String>,
    differ: bool,
    /// What every one of them ends with, or may.
    names: FileNames,
    /// The name that is being read (RFC 2231).
    open: Sections<'x>,
    /// Whether one of its sections may be cut before its end.
    is_open_loose: bool,
    count: usize,
    /// The last parameter, when it was a name between quotes.
    quoted_name: Option<&'x [u8]>,
}

impl<'x> Found<'x> {
    fn of(name: &'static str) -> Self {
        Self {
            name,
            encoded: None,
            plain: None,
            differ: false,
            names: FileNames::default(),
            open: Sections::default(),
            is_open_loose: false,
            count: 0,
            quoted_name: None,
        }
    }

    /// `false` when there are more names than are read.
    fn take(&mut self, parameter: Parameter<'_, 'x>, stops: &mut Stops) -> bool {
        let quoted_name = self.quoted_name.take();
        let (name, value, is_quoted) = match parameter {
            Parameter::Value {
                name,
                value,
                is_quoted,
            } => (name, value, is_quoted),
            Parameter::Rest(rest) => {
                if let Some(quoted) = quoted_name {
                    self.differ = true;
                    // Some join them.
                    let joined = [quoted, rest].concat();
                    let joined = known_extension(&String::from_utf8_lossy(&joined));
                    self.names.cut_ends.extend(joined);
                }
                return true;
            }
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
        self.quoted_name = is_quoted.then_some(value);
        let is_loose = !is_quoted && may_end_early(value);
        self.differ |= is_loose;
        let section = Section::of(form, value, is_quoted);
        let is_one_of_several = section.number.is_some();
        let ended = self.open.add(section);
        let ended_loose = if is_one_of_several {
            // Those that ended are of the name before this one.
            let was_loose = self.is_open_loose;
            self.is_open_loose = is_loose || ended.is_empty() && was_loose;
            was_loose
        } else {
            is_loose
        };
        self.add(ended, !form.is_empty(), ended_loose, stops);
        true
    }

    fn end(&mut self, stops: &mut Stops) {
        let ended = self.open.end();
        self.add(ended, true, self.is_open_loose, stops);
    }

    /// Takes the name in `sections`, which some readers cut when it `is_loose`.
    fn add(
        &mut self,
        sections: Vec<Section<'_>>,
        is_encoded: bool,
        is_loose: bool,
        stops: &mut Stops,
    ) {
        if sections.is_empty() {
            return;
        }
        let read = parameters::read(sections);
        if read.is_cut {
            stops.add(Limit::HeaderValues);
        }
        // Also when nothing is left of it here: others may find a name.
        self.differ |= read.is_disputed;
        // Of all that was read: what is kept may be cut.
        self.names.ends.extend(known_extension(&read.text));
        if is_loose || read.is_disputed {
            self.names.cut_ends.extend(cut_extensions(&read.text));
            // Some leave out the quotes in the middle of it.
            let without_quotes = known_extension(&read.text.replace('"', ""));
            self.names.cut_ends.extend(without_quotes);
        }
        let compressed = compressed_extension(&read.text);
        self.names.compressed.extend(compressed);
        let found = kept::file_name(&read.text, stops);
        if found.is_empty() {
            return;
        }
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

/// Whether some readers end this `value` without quotes before its end: at
/// white space, or at a character that needs quotes.
///
/// Encoded words at its start hold such characters and are let be: many
/// senders write names so, and nothing in one hides the rest of the name.
fn may_end_early(value: &[u8]) -> bool {
    /// The `tspecials` of RFC 2045, section 5.1.
    const SPECIALS: &[u8] = b"()<>@,;:\\\"/[]?=";
    let mut rest = value;
    while let Some(word) = Word::at_start_of(rest) {
        rest = &rest[word.length..];
    }
    rest.iter()
        .any(|byte| byte.is_ascii_whitespace() || SPECIALS.contains(byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parameters::DECODED_MAX_BYTES;

    fn read(disposition: &str, media_type: &str) -> (Option<String>, bool) {
        let mut stops = Stops::default();
        let (name, differ, _) = file_name(
            &[disposition.as_bytes()],
            &[media_type.as_bytes()],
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
                true,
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

    /// Names other readers may see otherwise, though there is one only.
    #[test]
    fn a_name_that_readers_take_otherwise_is_told() {
        for (parameters, name) in [
            // Some stop at a section that is missing.
            ("filename*0=evil.exe; filename*2=.txt", "evil.exe.txt"),
            (
                "filename*0*=utf-8''evil; filename*1*=%2Eexe; filename*3=.txt",
                "evil.exe.txt",
            ),
            ("filename*1=evil.exe; filename*2=.txt", "evil.exe.txt"),
            ("filename*1=evil.exe", "evil.exe"),
            // Some look for a charset in each section.
            (
                "filename*0*=utf-8''evil.exe; filename*1*=.txt''",
                "evil.exe.txt''",
            ),
            (
                "filename*0=evil.exe; filename*1*=utf-8''.txt",
                "evil.exe.txt",
            ),
            // A sign makes no section: these are two names.
            ("filename*+1=.txt; filename*0=evil.exe", ".txt"),
            // Some decode what they can of a word.
            (
                "filename=\"=?utf-8?b?ZXZpbC5leGU$?=\"",
                "=?utf-8?b?ZXZpbC5leGU$?=",
            ),
            (
                "filename=\"=?utf-8?q?evil=zz=2Eexe?=\"",
                "=?utf-8?q?evil=zz=2Eexe?=",
            ),
            (
                "filename=\"x=?utf-8?q?evil=2Eexe?=\"",
                "x=?utf-8?q?evil=2Eexe?=",
            ),
            (
                "filename*0=\"=?utf-8?b?ZXZpbC5l\"; filename*1=\"eGU=?=\"",
                "=?utf-8?b?ZXZpbC5leGU=?=",
            ),
            // What stands for a charset may be the name to some.
            ("filename*=evil.exe''; filename=ok.txt", "ok.txt"),
            ("filename*=evil.exe''.txt", ".txt"),
            ("filename*0*=evil.exe''; filename*1=ok.txt", "ok.txt"),
            // Some decode what is not decoded here.
            ("filename*=iso-2022-kr'ko'a.pdf", "a.pdf"),
            // Some end a name at a NUL.
            ("filename*=utf-8''evil.exe%00.txt", "evil.exe\u{fffd}.txt"),
            ("filename=\"evil.exe\0.txt\"", "evil.exe\u{fffd}.txt"),
        ] {
            assert_eq!(
                read(&format!("attachment; {parameters}"), "a/b"),
                (Some(name.to_owned()), true),
                "{parameters:?}"
            );
        }
        // Each character that needs quotes. A semicolon ends the value.
        for special in "()<>@,:\\\"/[]?= ".chars() {
            for (quote, differ) in [("", true), ("\"", false)] {
                let name = format!("evil.exe{special}x.txt");
                let written = match (quote, special) {
                    ("\"", '\\' | '"') => format!("evil.exe\\{special}x.txt"),
                    _ => name.clone(),
                };
                let value = format!("attachment; filename={quote}{written}{quote}");
                assert_eq!(read(&value, "a/b"), (Some(name), differ), "{value:?}");
            }
        }
    }

    /// What ordinary mail holds, with the small mistakes of many senders.
    #[test]
    fn an_ordinary_name_is_not_told() {
        for (parameters, name) in [
            ("filename=report-2026_v1.2.pdf", "report-2026_v1.2.pdf"),
            ("filename=o'brien.pdf", "o'brien.pdf"),
            (
                "filename=\"a=?b, [c] (d): e@f.pdf\"",
                "a=?b, [c] (d): e@f.pdf",
            ),
            ("filename*0=\"a \"; filename*1=\"b.pdf\"", "a b.pdf"),
            ("filename*1=\"b.pdf\"; filename*0=\"a \"", "a b.pdf"),
            ("filename*0*=utf-8''a; filename*1*=o'b.pdf", "ao'b.pdf"),
            (
                "filename*0*=utf-8''a%20; filename*1=\"''b.pdf\"",
                "a ''b.pdf",
            ),
            ("filename*=utf-8''100%.pdf", "100%.pdf"),
            // A charset that is not given, and others than the usual one.
            ("filename*=''a.pdf", "a.pdf"),
            ("filename*=cp932''a.pdf", "a.pdf"),
            ("filename*=iso-8859-1'fr'a.pdf", "a.pdf"),
            ("filename*=utf-8''; filename=a.pdf", "a.pdf"),
            // Encoded words, which have no place there.
            ("filename=\"=?utf-8?q?a=2Epdf?=\"", "a.pdf"),
            ("filename==?utf-8?q?a=2Epdf?=", "a.pdf"),
            ("filename==?utf-8?b?YQ==?==?utf-8?q?b?=.pdf", "ab.pdf"),
        ] {
            assert_eq!(
                read(&format!("attachment; {parameters}"), "a/b"),
                (Some(name.to_owned()), false),
                "{parameters:?}"
            );
        }
    }

    /// The first name counts to show it, and every name to judge the file.
    #[test]
    fn the_end_of_every_name_is_told() {
        let ends = |disposition: &str, media_type: &str| {
            let (_, _, names) = file_name(
                &[disposition.as_bytes()],
                &[media_type.as_bytes()],
                &mut Stops::default(),
            );
            let all = [names.ends, names.cut_ends, names.compressed];
            all.map(|ends| ends.into_iter().collect::<Vec<_>>().join(" "))
        };
        for (disposition, media_type, expected) in [
            ("a; filename=a.pdf", "a/b; name=a.pdf", ["pdf", "", ""]),
            ("a; filename=a.pdf", "a/b; name=a.exe", ["exe pdf", "", ""]),
            (
                "a; filename=a.pdf; filename*=utf-8''b%2Eexe%20",
                "a/b",
                ["exe pdf", "", ""],
            ),
            // Two well written names differ, and neither is cut.
            (
                "a; filename=\"Notes vue.js ete.txt\"; filename*=utf-8''Notes%20vue.js%20%C3%A9t%C3%A9.txt",
                "a/b",
                ["txt", "", ""],
            ),
            // One is cut, and the other is not.
            (
                "a; filename=my notes.txt; filename*=utf-8''On%20vue.js%20too.txt",
                "a/b",
                ["txt", "txt", ""],
            ),
            (
                "a; filename*0=a.exe b; filename*1=.txt",
                "a/b",
                ["txt", "exe txt", ""],
            ),
            (
                "a; filename*0=a b; filename*1=.txt; filename*0=\"c.js d.md\"",
                "a/b",
                ["md txt", "txt", ""],
            ),
            ("a; filename=\"a.exe (1).txt\"", "a/b", ["txt", "", ""]),
            // Some join what is in quotes and what is not.
            ("a; filename=\"a.txt\".exe", "a/b", ["txt", "exe", ""]),
            ("a; filename=\"a.e\"xe", "a/b", ["", "exe", ""]),
            ("a; filename=a.\"exe\"", "a/b", ["", "exe", ""]),
            ("a; filename=a.exe (1).txt", "a/b", ["txt", "exe txt", ""]),
            (
                "a; filename*=utf-8''a.exe%00.txt",
                "a/b",
                ["txt", "exe txt", ""],
            ),
            ("a; filename=a.exe.gz", "a/b", ["gz", "", "exe"]),
            ("a; filename=a.unknown", "a/b", ["", "", ""]),
            ("a", "a/b", ["", "", ""]),
        ] {
            assert_eq!(ends(disposition, media_type), expected, "{disposition}");
        }
        // Though what is kept of it is cut, and has blanks at its end.
        let long = format!(
            "a; filename=\"{}.exe{}\"",
            "a".repeat(9_000),
            " .".repeat(500)
        );
        assert_eq!(ends(&long, "a/b"), ["exe", "", ""]);
    }

    /// What is read of a disposition, and whether a limit was reached.
    fn read_start(disposition: &str) -> (Option<String>, bool) {
        let mut stops = Stops::default();
        let (name, _, _) = file_name(&[disposition.as_bytes()], &[], &mut stops);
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
        let marks = |bytes: usize| "%E2%80%8E".repeat(bytes / 3);
        let start = "; filename*=utf-8''";
        for before in ["", "a", "ab"] {
            let marks = marks(DECODED_MAX_BYTES + 3);
            let (name, is_stopped) = read_start(&format!("{start}{before}{marks}.pdf"));
            assert_eq!(name, Some(format!("{before}.pdf")));
            assert!(is_stopped);
        }
        // In sections or not, the limit is that of the name.
        let sections = |marks: &str| {
            let half = marks.len() / 2 / 9 * 9;
            let (start, end) = marks.split_at(half);
            read_start(&format!(
                "; filename*0*=utf-8''{start}; filename*1*={end}; filename*2=a"
            ))
        };
        let name = Some("a".to_owned());
        assert_eq!(sections(&marks(DECODED_MAX_BYTES)), (name.clone(), false));
        assert_eq!(sections(&marks(DECODED_MAX_BYTES + 3)), (name, true));
    }

    /// The names that are too long to be decoded whole, by the text in front
    /// of the escapes and by the end.
    #[test]
    fn the_end_of_a_long_name_is_read_whatever_is_cut_before_it() {
        const HALF: usize = DECODED_MAX_BYTES / 2;
        let ends_well = |disposition: &str| {
            let (name, is_stopped) = read_start(disposition);
            let name = name.expect("a name");
            assert!(name.ends_with("aaa.exe"), "{}", &name[name.len() - 80..]);
            assert!(is_stopped);
            name
        };
        // Kanji up to the extension, or up to a cut that is before, inside
        // and after the escape back to ASCII. The label is where the parser
        // finds it, in the first section or not.
        let kanji = "I%3D".repeat(DECODED_MAX_BYTES / 2);
        for start in [
            "; filename*=iso-2022-jp''",
            "; filename*=\"\r\n iso-2022-jp''",
            "; filename*=\"'iso-2022-jp'",
            "; filename*=\"x\\iso-2022-jp''",
            "; filename*0*=iso-2022-jp''%1B%24B; filename*1*=\"",
            "; filename*1*=\"",
        ] {
            let quote = if start.contains('"') { "\"" } else { "" };
            let after = if start.contains("*0") {
                ""
            } else if start.contains("*1") {
                "; filename*0*=iso-2022-jp''%1B%24B"
            } else {
                ""
            };
            for before in 0..=10 {
                let text = format!("{}%1B%24B{kanji}", "b".repeat(before));
                ends_well(&format!("{start}{text}%1B%28Baaa.exe{quote}{after}"));
            }
            for cut in 0..6 {
                let end = "a".repeat(HALF - ".exe".len() - cut);
                ends_well(&format!(
                    "{start}%1B%24B{kanji}%1B%28B{end}.exe{quote}{after}"
                ));
            }
        }
        // Two bytes for each character, whatever is before.
        for label in ["utf-16le", "utf-16be", "utf-16"] {
            let wide = |text: &str| -> String {
                let units = text.encode_utf16();
                let pairs = units.map(|unit| match label {
                    "utf-16be" => unit.to_be_bytes(),
                    _ => unit.to_le_bytes(),
                });
                pairs
                    .map(|[one, two]| format!("%{one:02X}%{two:02X}"))
                    .collect()
            };
            for name in ["aaa.exe", "aaa.exe1"] {
                let long = wide(&format!("{}{name}", "a".repeat(DECODED_MAX_BYTES)));
                let (read, _) = read_start(&format!("; filename*={label}''{long}"));
                assert!(read.is_some_and(|read| read.ends_with(name)), "{label}");
            }
            // One byte more is a wrong character at the end, not all of them.
            let long = wide(&format!("{}aaa.exe", "a".repeat(DECODED_MAX_BYTES)));
            let (read, _) = read_start(&format!("; filename*={label}''{long}%00"));
            assert!(read.is_some_and(|read| read.ends_with("aaa.exe\u{fffd}")));
        }
        let long = "%00a".repeat(DECODED_MAX_BYTES);
        ends_well(&format!("; filename*=utf-16''%FE%FF{long}%00.%00e%00x%00e"));
        // Nothing is added where the others are cut.
        for (label, character) in [("utf-8", "%E8%A1%A8"), ("shift_jis", "%95%5C")] {
            for before in 0..=4 {
                let text = format!("{}{}", "b".repeat(before), character.repeat(HALF));
                let name = ends_well(&format!("; filename*={label}''{text}aaa.exe"));
                let shown = name.trim_start_matches('b').trim_end_matches("aaa.exe");
                let is_whole = shown.chars().all(|character| character == '\u{8868}');
                assert!(is_whole || label != "utf-8", "{label} {before}");
                assert!(!shown.contains("(B"), "{label} {before}");
            }
        }
    }
}
