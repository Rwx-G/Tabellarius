//! Text in the charset it names, where `mail-parser` alone does not do.
//!
//! Its feature `full_encoding` reads the charsets of several bytes per
//! character with `encoding_rs`, as the encoding standard of the WHATWG has
//! it. Three things are read otherwise here.
//!
//! - The standard has labels it does not decode, on purpose: a whole text
//!   becomes one U+FFFD. A name or a boundary would be lost in silence, so
//!   these are read as any charset nobody knows is, as UTF-8.
//! - A byte order mark wins over the charset. One of UTF-16 would hide the
//!   ASCII after it, so it is a wrong text in any other charset.
//! - A few names that mail has are not in the standard: [`ALIASES`].
//!
//! A byte that is wrong never takes a separator, a quote, a bracket of HTML
//! or a line end after it. It may take what the second byte of a character
//! may be: a letter, `@`, `[`, a backslash or `|` for instance, and in
//! GB18030 a digit. ISO-2022-JP is another matter: ASCII means something else
//! there until an escape says otherwise, so in a body it ends with its line.

use std::borrow::Cow;

use mail_parser::Charset;

/// Names the parser does not know, with one it knows for the same bytes.
const ALIASES: &[(&str, &str)] = &[
    // The code pages of Windows, by the numbers it gives them.
    ("cp932", "shift_jis"),
    ("cp950", "big5"),
    ("cp50220", "iso-2022-jp"),
    ("cp50221", "iso-2022-jp"),
    // RFC 2237 and RFC 1554: more sets of characters for the same escapes.
    // Those the first one has not become U+FFFD.
    ("iso-2022-jp-1", "iso-2022-jp"),
    ("iso-2022-jp-2", "iso-2022-jp"),
    // What converters of Japanese call the variant of Windows.
    ("iso-2022-jp-ms", "iso-2022-jp"),
];

const MARKS_OF_UTF_16: &[&[u8]] = &[b"\xff\xfe", b"\xfe\xff"];
const MARK_OF_UTF_8: &[u8] = b"\xef\xbb\xbf";

/// The charset `label` is read in: UTF-8 when nobody decodes it.
fn charset_of(label: &[u8]) -> Charset {
    Charset::from_label(label)
        .or_else(|| Charset::from_label(alias(label)?.as_bytes()))
        .filter(|&charset| charset != Charset::Replacement)
        .unwrap_or_default()
}

/// The text of a name whose bytes are in the charset of `label`, which is
/// empty when none is given.
pub(crate) fn text<'x>(label: &[u8], bytes: &'x [u8]) -> Cow<'x, str> {
    decode(charset_of(label), bytes)
}

/// The two ends of a [`text`] that is too long, `half` bytes each.
pub(crate) fn ends(label: &[u8], bytes: &[u8], half: usize) -> String {
    let charset = match (charset_of(label), bytes) {
        (Charset::Utf16, [0xfe, 0xff, ..]) => Charset::Utf16Be,
        (Charset::Utf16, _) => Charset::Utf16Le,
        (charset, _) => charset,
    };
    let mut cut = bytes.len() - half;
    if is_utf_16(charset) {
        cut += cut % 2;
    }
    let mut ends = up_to_a_cut(charset, &bytes[..half]).into_owned();
    // ISO-2022-JP is taken for ASCII up to its next escape there: the end
    // of a name is its extension.
    let end = without_marks(charset, &bytes[cut..]);
    ends.push_str(end.trim_start_matches(char::REPLACEMENT_CHARACTER));
    ends
}

/// Whether the parser reads another text than the one these `bytes` are in
/// the charset of `label`.
pub(crate) fn is_misread(label: &[u8], bytes: &[u8]) -> bool {
    let known = Charset::from_label(label).unwrap_or_default();
    let charset = charset_of(label);
    (known != charset || is_marked(bytes)) && known.decode(bytes) != without_marks(charset, bytes)
}

/// Whether each byte below 128 is the character of ASCII in the charset of
/// `label`, wherever it is, but for one that ends a character: never a bracket
/// of HTML.
pub(crate) fn is_ascii_kept(label: Option<&str>) -> bool {
    let charset = charset_of(label.unwrap_or_default().as_bytes());
    !is_utf_16(charset) && !matches!(charset, Charset::Utf7 | Charset::Iso2022Jp)
}

/// Whether what `label` names is read by `encoding_rs`, which has the marks
/// of [`is_misread`], or by nobody but this crate.
pub(crate) fn is_of_several_bytes(label: &[u8]) -> bool {
    let mark = MARKS_OF_UTF_16[0];
    match Charset::from_label(label) {
        None => alias(label).is_some(),
        Some(Charset::Replacement) => true,
        Some(charset) => {
            !is_utf_16(charset) && charset.decode(mark) != without_marks(charset, mark)
        }
    }
}

/// Whether the parser makes one U+FFFD of any text in what `label` names.
pub(crate) fn is_undecoded(label: &[u8]) -> bool {
    Charset::from_label(label) == Some(Charset::Replacement)
}

/// Whether `label` names a charset that is decoded here.
pub(crate) fn is_decoded(label: &[u8]) -> bool {
    match Charset::from_label(label) {
        None => alias(label).is_some(),
        Some(charset) => charset != Charset::Replacement,
    }
}

/// The name the parser knows for one of [`ALIASES`].
pub(crate) fn alias(label: &[u8]) -> Option<&'static str> {
    let mut known = ALIASES.iter();
    known
        .find(|(alias, _)| label.eq_ignore_ascii_case(alias.as_bytes()))
        .map(|(_, known)| *known)
}

/// The text of a body, once its transfer encoding is decoded, in the charset
/// of `label`, for whoever decodes it with [`Decoding`](crate::Decoding). When
/// it `is_cut`, `bytes` are its start, and what the cut leaves of a character is
/// left out.
///
/// ```
/// use tabellarius_mime::decoded_text;
///
/// assert_eq!(decoded_text(Some("iso-8859-1"), b"caf\xe9", false), "caf\u{e9}");
/// assert_eq!(decoded_text(None, b"caf\xc3", true), "caf");
/// ```
pub fn decoded_text<'x>(label: Option<&str>, bytes: &'x [u8], is_cut: bool) -> Cow<'x, str> {
    body(label, bytes, is_cut)
}

/// The text of a body in the charset of `label`. The end of `bytes` is no
/// end of the text when it `is_cut`, and what the cut leaves of a character
/// is left out.
pub(crate) fn body<'x>(label: Option<&str>, bytes: &'x [u8], is_cut: bool) -> Cow<'x, str> {
    let charset = charset_of(label.unwrap_or_default().as_bytes());
    if is_cut {
        up_to_a_cut(charset, bytes)
    } else {
        by_lines(charset, bytes)
    }
}

fn up_to_a_cut(charset: Charset, bytes: &[u8]) -> Cow<'_, str> {
    let bytes = if charset == Charset::Iso2022Jp {
        without_cut_escape(bytes)
    } else {
        bytes
    };
    let mut text = by_lines(charset, bytes);
    let whole = text.trim_end_matches(char::REPLACEMENT_CHARACTER).len();
    match &mut text {
        Cow::Borrowed(text) => *text = &text[..whole],
        Cow::Owned(text) => text.truncate(whole),
    }
    text
}

/// Every line of ISO-2022-JP starts in ASCII, as it has to end there (RFC
/// 1468): what is never closed takes its own line and no other.
fn by_lines(charset: Charset, bytes: &[u8]) -> Cow<'_, str> {
    if charset != Charset::Iso2022Jp {
        return decode(charset, bytes);
    }
    let mut text = String::new();
    for (place, line) in bytes
        .split_inclusive(|byte| matches!(byte, b'\r' | b'\n'))
        .enumerate()
    {
        let (line, end) = match line.split_last() {
            Some((&end @ (b'\r' | b'\n'), line)) => (line, Some(end)),
            _ => (line, None),
        };
        // A mark is one at the start of the body alone.
        text.push_str(&if place == 0 {
            decode(charset, line)
        } else {
            without_marks(charset, line)
        });
        text.extend(end.map(char::from));
    }
    Cow::Owned(text)
}

/// `bytes` without the start of an escape that a cut leaves at their end:
/// its second byte would be read as a letter.
fn without_cut_escape(bytes: &[u8]) -> &[u8] {
    const STARTS: [&[u8]; 3] = [b"\x1b", b"\x1b$", b"\x1b("];
    STARTS
        .iter()
        .find_map(|start| bytes.strip_suffix(*start))
        .unwrap_or(bytes)
}

fn is_utf_16(charset: Charset) -> bool {
    matches!(
        charset,
        Charset::Utf16 | Charset::Utf16Le | Charset::Utf16Be
    )
}

fn is_marked(bytes: &[u8]) -> bool {
    let mut marks = MARKS_OF_UTF_16.iter().chain([&MARK_OF_UTF_8]);
    marks.any(|mark| bytes.starts_with(mark))
}

/// `bytes` in `charset`, and never in UTF-16 for the mark they start with.
fn decode(charset: Charset, bytes: &[u8]) -> Cow<'_, str> {
    if MARKS_OF_UTF_16.iter().any(|mark| bytes.starts_with(mark)) {
        without_marks(charset, bytes)
    } else {
        charset.decode(bytes)
    }
}

/// `bytes` in `charset`, whatever mark they start with.
fn without_marks(charset: Charset, bytes: &[u8]) -> Cow<'_, str> {
    if !is_marked(bytes) || is_utf_16(charset) {
        return charset.decode(bytes);
    }
    // A mark is one at the start alone.
    let mut text = charset.decode(&[b" ", bytes].concat()).into_owned();
    text.remove(0);
    Cow::Owned(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The charsets of several bytes per character, each with a character of
    /// every length it has.
    const SEVERAL_BYTES: &[(&str, &[&[u8]])] = &[
        ("shift_jis", &[b"\xb1", b"\x95\x5c"]),
        ("euc-jp", &[b"\xc9\xbd", b"\x8e\xb1", b"\x8f\xb0\xa1"]),
        ("gb2312", &[b"\xb1\xed"]),
        ("gbk", &[b"\x81\x40"]),
        ("gb18030", &[b"\xb1\xed", b"\x95\x32\x82\x36"]),
        ("big5", &[b"\xa5\x5c"]),
        ("euc-kr", &[b"\xc7\xa5"]),
    ];

    /// Labels that others decode, and this one does not.
    const UNDECODED: &[&str] = &["iso-2022-kr", "ISO-2022-CN", "hz-gb-2312", "replacement"];

    fn whole(label: &str, bytes: &[u8]) -> String {
        body(Some(label), bytes, false).into_owned()
    }

    fn subject(value: &str) -> String {
        crate::read(format!("Subject: {value}\n\n").as_bytes()).subject
    }

    /// The name of a sender written as `value`.
    fn name(value: &str) -> String {
        let mail = format!("From: {value} <a@example.com>\n\n");
        let mailbox = crate::read(mail.as_bytes())
            .from
            .remove(0)
            .mailboxes
            .remove(0);
        assert_eq!(mailbox.address.as_deref(), Some("a@example.com"));
        mailbox.name.unwrap_or_default()
    }

    /// What `value`, a parameter of an attachment, names its file.
    fn file_name(value: &str) -> Option<String> {
        let mail = format!("Content-Disposition: attachment; {value}\n\n");
        let part = crate::read(mail.as_bytes()).parts.remove(0);
        part.file_name.map(|name| name.as_text().to_owned())
    }

    fn in_q(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("={byte:02X}")).collect()
    }

    #[test]
    fn a_byte_that_is_wrong_takes_no_ascii_that_matters() {
        for (label, characters) in SEVERAL_BYTES {
            // Any byte that may start a character, and any start of one.
            let mut starts: Vec<Vec<u8>> = (0x80..=0xff).map(|byte| vec![byte]).collect();
            for character in *characters {
                starts.extend((1..character.len()).map(|end| character[..end].to_vec()));
            }
            for start in starts {
                for next in b"<>\"'&=;:,. /\r\n\t" {
                    let next = char::from(*next);
                    let text = [&start[..], next.to_string().as_bytes(), b"b"].concat();
                    let read = whole(label, &text);
                    assert!(
                        read.ends_with(&format!("{next}b")),
                        "{label} {text:x?}: {read:?}"
                    );
                    let read = crate::read(
                        format!("Subject: =?{label}?q?{}?=\n\n", in_q(&text)).as_bytes(),
                    )
                    .subject;
                    // A line break is a space in a subject.
                    let next = if next.is_whitespace() { ' ' } else { next };
                    assert!(
                        read.ends_with(&format!("{next}b")),
                        "{label} {text:x?}: {read:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn iso_2022_jp_ends_with_its_line_or_its_words() {
        const LABEL: &str = "iso-2022-jp";
        for (bytes, text) in [
            // Closed, as it should be.
            (&b"a \x1b$BI=\x1b(B b"[..], "a \u{8868} b"),
            (b"\x1b(I1\x1b(B", "\u{ff71}"),
            // Never closed: the next line is ASCII, whatever ends this one,
            // a character cut in two included.
            (b"\x1b$BI=\n<b>", "\u{8868}\n<b>"),
            (b"\x1b$BI=\r\n<b>", "\u{8868}\r\n<b>"),
            (b"\x1b$BI=I\n<b>", "\u{8868}\u{fffd}\n<b>"),
            (b"\x1b(I1\r<b>", "\u{ff71}\r<b>"),
            // Escapes alone, twice in a row, or nobody knows.
            (b"\x1b$B\x1b(B", ""),
            (b"\x1b$B\x1b(B\x1b$B\x1b(B<", "<"),
            (b"\x1b$X<b>", "\u{fffd}$X<b>"),
            (b"\x1b", "\u{fffd}"),
        ] {
            assert_eq!(whole(LABEL, bytes), text, "{bytes:x?}");
        }
        // Words in a row with the same label are one text, since a character
        // may be cut between two: the next one goes on in kanji.
        let open = "=?iso-2022-jp?q?=1B$BI=3D?=";
        assert_eq!(
            subject(&format!("{open} =?iso-2022-jp?q?<b>a?=")),
            "\u{8868}\u{932b}\u{937e}"
        );
        // A word with another label starts in ASCII, were it another name of
        // the same charset, and so does what no word holds.
        assert_eq!(
            subject(&format!("{open} =?csiso2022jp?q?<b>a?=")),
            "\u{8868}<b>a"
        );
        assert_eq!(subject(&format!("{open} <b>")), "\u{8868} <b>");
        assert_eq!(subject(&format!("{open} =?utf-8?q?<b>?=")), "\u{8868}<b>");
        let mail = format!("From: {open} <a@example.com>, B <b@example.com>\n\n");
        let from = &crate::read(mail.as_bytes()).from[0].mailboxes;
        let shown: Vec<_> = from
            .iter()
            .map(|one| (one.name.as_deref(), one.address.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                (Some("\u{8868}"), Some("a@example.com")),
                (Some("B"), Some("b@example.com"))
            ]
        );
    }

    #[test]
    fn a_mark_of_utf_16_does_not_change_the_charset() {
        for (label, _) in SEVERAL_BYTES {
            for mark in [b"\xff\xfe", b"\xfe\xff"] {
                let text = [&mark[..], b"\n<b>"].concat();
                assert!(whole(label, &text).ends_with("\n<b>"), "{label}");
            }
        }
        assert_eq!(
            whole("iso-2022-jp", b"a\n\xff\xfe<b>"),
            "a\n\u{fffd}\u{fffd}<b>"
        );
        assert_eq!(whole("iso-8859-1", b"\xff\xfe<b>"), "\u{ff}\u{fe}<b>");
        // In a subject and in a name too. A file name and a boundary are
        // parameters.
        for mark in ["=FF=FE", "=FE=FF"] {
            for word in [
                format!("=?gb2312?q?{mark}invoice1=2Eexe?="),
                format!("=?gb2312?q?{mark}?= =?gb2312?q?invoice1=2Eexe?="),
            ] {
                for read in [subject(&word), name(&word)] {
                    assert!(read.starts_with('\u{fffd}'), "{word} {read:?}");
                    // Its first letter may be the end of a character there.
                    assert!(read.ends_with("nvoice1.exe"), "{word} {read:?}");
                }
            }
        }
        // It is one in UTF-16, and a character where the order is named.
        assert_eq!(whole("utf-16", b"\xfe\xff\0a"), "a");
        assert_eq!(whole("utf-16le", b"\xff\xfea\0"), "\u{feff}a");
        assert_eq!(whole("utf-16be", b"\xfe\xff\0a"), "\u{feff}a");
    }

    #[test]
    fn a_mark_of_utf_8_is_one_at_the_start_of_a_body_alone() {
        let kanji = b"\xef\xbb\xbf\x1b$BI=\x1b(B";
        assert_eq!(whole("iso-2022-jp", &kanji[3..]), "\u{8868}");
        // UTF-8 then, where the escapes are letters.
        assert_eq!(whole("iso-2022-jp", kanji), "\x1b$BI=\x1b(B");
        let second = [&b"a\n"[..], kanji].concat();
        assert_eq!(
            whole("iso-2022-jp", &second),
            "a\n\u{fffd}\u{fffd}\u{fffd}\u{8868}"
        );
    }

    #[test]
    fn a_name_the_parser_does_not_know_is_that_of_another() {
        for (alias, known) in ALIASES {
            assert_eq!(Charset::from_label(alias.as_bytes()), None, "{alias}");
            let samples = [&b"\x95\x5c"[..], b"\xa5\x5c", b"\x1b$BI=\x1b(B"];
            let mut decoded = 0;
            for bytes in samples {
                let text = whole(known, bytes);
                assert_eq!(whole(alias, bytes), text, "{alias}");
                assert_eq!(whole(&alias.to_uppercase(), bytes), text, "{alias}");
                let word = format!("=?{alias}?q?{}?=", in_q(bytes));
                let escaped = in_q(bytes).replace('=', "%");
                if text.contains([char::REPLACEMENT_CHARACTER, '\x1b']) {
                    continue;
                }
                decoded += 1;
                assert_eq!(subject(&word), text, "{alias}");
                assert_eq!(name(&word), text, "{alias}");
                for value in [
                    format!("filename=\"{word}\""),
                    format!("filename*={alias}''{escaped}"),
                ] {
                    assert_eq!(file_name(&value).as_deref(), Some(&*text), "{value}");
                }
            }
            assert!(decoded > 0, "{alias}");
        }
    }

    #[test]
    fn a_text_that_is_no_word_is_not_changed() {
        for label in UNDECODED {
            for text in [
                format!("a=?{label}? b"),
                format!("=?{label}?x?a?="),
                format!("=?{label}?q?a"),
                format!("=?{label}?b?*broken*?="),
            ] {
                assert_eq!(subject(&text), text);
                assert_eq!(name(&text), text);
                let mail = format!("From: a@example.com ({text})\nTo: {text}: b@example.com;\n\n");
                let message = crate::read(mail.as_bytes());
                let comment = message.from[0].mailboxes[0].name.as_deref();
                assert_eq!(comment, Some(&*text));
                assert_eq!(message.to[0].name.as_deref(), Some(&*text));
            }
        }
    }

    #[test]
    fn a_text_that_is_cut_ends_with_a_character() {
        for (label, characters) in SEVERAL_BYTES {
            for character in *characters {
                let two = character.repeat(2);
                let text = whole(label, &two);
                let one = whole(label, character);
                assert_eq!(one.chars().count(), 1, "{label}");
                assert!(!text.contains(char::REPLACEMENT_CHARACTER), "{label}");
                for end in character.len()..two.len() {
                    assert_eq!(body(Some(label), &two[..end], true), one, "{label} {end}");
                }
                assert_eq!(body(Some(label), &two, true), text, "{label}");
            }
        }
        let text = b"a\x1b(I1\x1b$BI=\x1b(B";
        for (ends, read) in [
            (1..5, "a"),
            (5..10, "a\u{ff71}"),
            (10..14, "a\u{ff71}\u{8868}"),
        ] {
            for end in ends {
                assert_eq!(body(Some("iso-2022-jp"), &text[..end], true), read, "{end}");
            }
        }
        assert_eq!(text.len(), 13);
    }

    /// The feature of the parser that reads the charsets above leaves these
    /// as they were without it, UTF-16 too, which `encoding_rs` reads then.
    #[test]
    fn the_other_charsets_are_read_as_they_were() {
        for (label, bytes, text) in [
            ("us-ascii", &b"\x80\xe9"[..], "\u{20ac}\u{e9}"),
            ("iso-8859-1", b"\x80\xe9", "\u{20ac}\u{e9}"),
            ("latin1", b"\x80\xe9", "\u{20ac}\u{e9}"),
            ("windows-1252", b"\x80\xe9", "\u{20ac}\u{e9}"),
            ("iso-8859-2", b"\xb1", "\u{105}"),
            ("iso-8859-9", b"\x80\xfd", "\u{20ac}\u{131}"),
            ("iso-8859-15", b"\xa4", "\u{20ac}"),
            ("windows-1251", b"\xc0", "\u{410}"),
            ("koi8-r", b"\xc1", "\u{430}"),
            ("tis-620", b"\xa1", "\u{e01}"),
            ("macintosh", b"\x8e", "\u{e9}"),
            ("utf-8", b"\xc3\xa9\xff", "\u{e9}\u{fffd}"),
            ("utf-16le", b"a\0\x00\xd8b\0", "a\u{fffd}b"),
            ("utf-16be", b"\0a\0", "a\u{fffd}"),
            ("utf-16", b"\xff\xfea\0", "a"),
            // The parser reads it by itself.
            ("utf-7", b"a+AOk-", "a\u{e9}"),
            ("x-unknown", b"a\xc3\xa9\xff", "a\u{e9}\u{fffd}"),
            ("", b"a\xc3\xa9\xff", "a\u{e9}\u{fffd}"),
        ] {
            assert_eq!(whole(label, bytes), text, "{label}");
            let word = format!("=?{label}?q?{}?=", in_q(bytes));
            if !label.is_empty() {
                assert_eq!(subject(&word), text, "{label}");
            }
        }
    }

    /// These have one byte per character. Without the feature nobody knew
    /// them, and they were read as UTF-8.
    #[test]
    fn a_few_charsets_of_one_byte_are_read_too() {
        for (label, text) in [
            ("ibm866", "\u{410}\u{440}"),
            ("x-mac-cyrillic", "\u{410}\u{430}"),
            ("x-user-defined", "\u{f780}\u{f7e0}"),
        ] {
            assert_eq!(whole(label, b"\x80\xe0"), text, "{label}");
        }
    }

    #[test]
    fn a_charset_that_is_not_decoded_on_purpose_is_read_as_an_unknown_one() {
        // The letters it is written with, not those they stand for.
        for (label, written) in [
            ("hz-gb-2312", "~{<:Ky~}"),
            ("iso-2022-kr", "\x1b$)C\x0e0!\x0f"),
        ] {
            assert_eq!(whole(label, written.as_bytes()), written);
        }
        for label in UNDECODED {
            assert_eq!(whole(label, b"evil.exe \xff"), "evil.exe \u{fffd}");
            assert_eq!(subject(&format!("a =?{label}?q?b=FF?=")), "a b\u{fffd}");
            assert_eq!(
                subject(&format!("=?{label}*ko?b?Yg==?= {label}")),
                format!("b {label}")
            );
            // Each of them, on another line too.
            let word = |text: &str| format!("=?{label}?q?{text}?=");
            let two = format!("{} x {}\r\n {}", word("a"), word("b"), word("c"));
            assert_eq!(subject(&two), "a x bc");
            assert_eq!(name(&two), "a x bc");
            assert_eq!(
                file_name(&format!("filename=\"{two}\"")).as_deref(),
                Some("a x bc")
            );
            // What is no word stays as it is written.
            assert_eq!(
                subject(&format!("{label}? a*={label}'")),
                format!("{label}? a*={label}'")
            );

            let mail = format!(
                "From: =?{label}?q?Ann?= <a@example.com>, =?{label}?q?a?=@example.com\n\
                 To: =?{label}?q?Team?=: b@example.com;\n\n"
            );
            let message = crate::read(mail.as_bytes());
            let from = &message.from[0].mailboxes;
            assert_eq!(from[0].name.as_deref(), Some("Ann"));
            // An address is what is written.
            assert_eq!(
                from[1].address,
                Some(format!("=?{label}?q?a?=@example.com"))
            );
            assert_eq!(message.to[0].name.as_deref(), Some("Team"));

            for value in [
                format!("filename*={label}''evil%2Eexe"),
                format!("filename*=\"{label}'ko'evil%2Eexe\""),
                format!("filename*=\"\\{label}''evil%2Eexe\""),
                format!("filename*0*={label}''evil; filename*1*=%2Eexe"),
                format!("filename=\"=?{label}?q?evil=2Eexe?=\""),
            ] {
                assert_eq!(file_name(&value).as_deref(), Some("evil.exe"), "{value}");
            }
        }
    }
}
