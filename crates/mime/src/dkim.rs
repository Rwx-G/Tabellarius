//! What a DKIM signature covers of a message, in the form `relaxed/relaxed` of
//! RFC 6376, section 3.4: read by pieces, for who hashes and signs it.

use tabellarius_types::host::DomainName;

use crate::described::address_entries;
use crate::message::AddressEntry;

/// The fields signed as often as a message has them and once more, so that none
/// can be added on the way (RFC 6376, section 8.15): who reads the message sees
/// them, or what they make of its text.
pub const SEALED_FIELDS: &[&str] = &[
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Reply-To",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
];

/// The fields signed as often as a message has them: a mailing list that passes
/// it on may add its own, and the signature holds. Those that each copy of List
/// mail has for its recipient are the last: whoever signs the copies hashes the
/// others once.
pub const COVERED_FIELDS: &[&str] = &[
    "Sender",
    "In-Reply-To",
    "References",
    "Auto-Submitted",
    "Feedback-ID",
    "Resent-Date",
    "Resent-From",
    "Resent-Sender",
    "Resent-To",
    "Resent-Cc",
    "Resent-Message-ID",
    "List-Id",
    "List-Help",
    "List-Subscribe",
    "List-Post",
    "List-Owner",
    "List-Archive",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
];

const CRLF: &[u8] = b"\r\n";

/// Whether `name`, as a header has it, is that of a field that is signed.
fn is_signed(name: &[u8]) -> bool {
    let mut names = SEALED_FIELDS.iter().chain(COVERED_FIELDS);
    names.any(|signed| name.eq_ignore_ascii_case(signed.as_bytes()))
}

/// The longest name of a field that is signed.
fn name_max_bytes() -> usize {
    let names = SEALED_FIELDS.iter().chain(COVERED_FIELDS);
    names.map(|name| name.len()).max().unwrap_or_default()
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// The value of a field in its relaxed form (RFC 6376, section 3.4.2), added to
/// a text byte by byte.
#[derive(Default)]
struct RelaxedValue {
    /// Where it starts in the text.
    start: usize,
    /// Whether blanks wait for what comes after them.
    has_blank: bool,
}

impl RelaxedValue {
    /// Begins the field `name` at the end of `text`.
    fn begin(name: &[u8], text: &mut Vec<u8>) -> Self {
        text.extend(name.iter().map(u8::to_ascii_lowercase));
        text.push(b':');
        Self {
            start: text.len(),
            has_blank: false,
        }
    }

    fn push(&mut self, byte: u8, text: &mut Vec<u8>) {
        match byte {
            b' ' | b'\t' => self.has_blank = true,
            b'\r' | b'\n' => {}
            _ => {
                if self.has_blank && text.len() > self.start {
                    text.push(b' ');
                }
                self.has_blank = false;
                text.push(byte);
            }
        }
    }
}

/// The relaxed form of the field `name` with the raw `value`, without a line
/// end: how a signature covers the header it stands in (RFC 6376, section 3.7).
///
/// ```
/// let value = b" v=1;\r\n\tb=";
/// let field = tabellarius_mime::relaxed_field("DKIM-Signature", value);
/// assert_eq!(field, b"dkim-signature:v=1; b=");
/// ```
pub fn relaxed_field(name: &str, value: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(name.len() + b":".len() + value.len());
    let mut relaxed = RelaxedValue::begin(name.as_bytes(), &mut text);
    for byte in value {
        relaxed.push(*byte, &mut text);
    }
    text
}

/// Where the reader of a header is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// At the start of a line.
    Start,
    /// There, behind the CR of what may be the empty line.
    StartAfterCr,
    /// In the name of a field, which may be signed so far.
    Name,
    /// In the value of a field that is signed.
    Value,
    /// In a line that is not.
    Passed,
    /// Behind the empty line.
    Ended,
}

/// Reads the fields a signature covers from a header that comes in pieces, each
/// of whose lines ends with CR LF.
pub struct SignedFieldsReader {
    place: Place,
    /// The name of the field under way, as far as it came, and whether a blank
    /// came behind it.
    name: Vec<u8>,
    name_max_bytes: usize,
    is_name_over: bool,
    /// The value under way, or the last one: a fold may go on with it.
    value: Option<RelaxedValue>,
    fields: SignedFields,
    most: usize,
}

impl SignedFieldsReader {
    /// At the start of a header whose signed fields may have `most` bytes.
    pub fn new(most: usize) -> Self {
        Self {
            place: Place::Start,
            name: Vec::new(),
            name_max_bytes: name_max_bytes(),
            is_name_over: false,
            value: None,
            fields: SignedFields::default(),
            most,
        }
    }

    /// Reads `piece`, and returns what of it is behind the header.
    pub fn push<'p>(&mut self, mut piece: &'p [u8]) -> &'p [u8] {
        while let Some((&byte, rest)) = piece.split_first() {
            match self.place {
                Place::Ended => break,
                Place::Passed => {
                    let end = piece.iter().position(|byte| *byte == b'\n');
                    let Some(end) = end else {
                        return &[];
                    };
                    self.place = Place::Start;
                    piece = &piece[end + 1..];
                    continue;
                }
                Place::Start if is_blank(byte) => {
                    self.place = match self.value {
                        Some(_) => Place::Value,
                        None => Place::Passed,
                    };
                    continue;
                }
                Place::Start => {
                    self.end_field();
                    if byte != b'\r' {
                        self.name.clear();
                        self.is_name_over = false;
                        self.place = Place::Name;
                        continue;
                    }
                    self.place = Place::StartAfterCr;
                }
                Place::StartAfterCr => {
                    self.place = match byte {
                        b'\n' => Place::Ended,
                        _ => Place::Passed,
                    };
                }
                Place::Name => self.push_to_name(byte),
                Place::Value => self.push_to_value(byte),
            }
            piece = rest;
        }
        piece
    }

    fn push_to_name(&mut self, byte: u8) {
        match byte {
            b':' if is_signed(&self.name) => {
                self.fields.written_bytes += self.name.len() + b":".len();
                self.value = Some(RelaxedValue::begin(&self.name, &mut self.fields.canonical));
                self.place = Place::Value;
            }
            b'\n' => self.place = Place::Start,
            _ if is_blank(byte) => self.is_name_over = true,
            _ if byte == b':' || self.is_name_over || self.name.len() == self.name_max_bytes => {
                self.place = Place::Passed;
            }
            _ => self.name.push(byte),
        }
    }

    fn push_to_value(&mut self, byte: u8) {
        self.fields.written_bytes += 1;
        if byte == b'\n' {
            self.place = Place::Start;
        }
        if self.fields.written_bytes > self.most {
            // What was kept is of no use any more.
            self.fields.canonical = Vec::new();
        } else if let Some(value) = &mut self.value {
            value.push(byte, &mut self.fields.canonical);
        }
    }

    fn end_field(&mut self) {
        if self.value.take().is_some() {
            self.fields.canonical.extend_from_slice(CRLF);
        }
    }

    /// The fields, once all of the header came; `None` when they have more bytes
    /// than they may.
    pub fn finish(mut self) -> Option<SignedFields> {
        self.end_field();
        (self.fields.written_bytes <= self.most).then_some(self.fields)
    }
}

/// The fields of a header, or of a part of one, that a signature covers.
///
/// ```
/// use tabellarius_mime::{SignedFields, SignedFieldsReader};
///
/// let mut reader = SignedFieldsReader::new(1_000);
/// let body = reader.push(b"SUBJECT: a\r\n\tb \r\nX-Other: c\r\n\r\nthe body");
/// assert_eq!(body, b"the body");
/// let fields = reader.finish().expect("short");
/// let (mut times, mut covered) = (0, Vec::new());
/// SignedFields::each(&[&fields], |name, canonical| {
///     times += usize::from(name == "Subject");
///     covered.extend_from_slice(canonical);
/// });
/// assert_eq!((times, &covered[..]), (2, &b"subject:a b\r\n"[..]));
/// ```
#[derive(Clone, Default)]
pub struct SignedFields {
    /// Each in its relaxed form, on a line of its own.
    canonical: Vec<u8>,
    written_bytes: usize,
}

impl SignedFields {
    /// How many bytes they have in the header.
    pub fn written_bytes(&self) -> usize {
        self.written_bytes
    }

    /// Gives `take` each name the tag `h=` has, in its order, with the field it
    /// stands for in its relaxed form, or nothing for one that is not there.
    /// `parts` are those of one header, from the top. Of the fields with one name
    /// the lowest is the first (RFC 6376, section 5.4.2).
    pub fn each(parts: &[&Self], mut take: impl FnMut(&'static str, &[u8])) {
        for &name in SEALED_FIELDS {
            Self::each_named(parts, name, |field| take(name, field));
            take(name, &[]);
        }
        for &name in COVERED_FIELDS {
            Self::each_named(parts, name, |field| take(name, field));
        }
    }

    /// Gives `take` the fields `name`, from the bottom.
    fn each_named(parts: &[&Self], name: &str, mut take: impl FnMut(&[u8])) {
        for part in parts.iter().rev() {
            let mut rest = &part.canonical[..];
            while let Some(before) = rest.strip_suffix(CRLF) {
                let start = before.iter().rposition(|byte| *byte == b'\n');
                let (above, field) = rest.split_at(start.map_or(0, |end| end + 1));
                if field.get(name.len()) == Some(&b':')
                    && field[..name.len()].eq_ignore_ascii_case(name.as_bytes())
                {
                    take(field);
                }
                rest = above;
            }
        }
    }

    /// The domain of the one mailbox of the one `From` of `parts`; `None` when
    /// there is not exactly one of each.
    pub fn author_domain(parts: &[&Self]) -> Option<DomainName> {
        let mut found = Vec::new();
        Self::each_named(parts, "From", |field| {
            address_entries(&field["From:".len()..], false, |entry| {
                found.push(match entry {
                    AddressEntry::Mailbox(mailbox) => mailbox.address,
                    AddressEntry::Group(_) | AddressEntry::GroupEnd => None,
                });
            });
            // One `From` with nobody in it is one too many as well.
            found.push(None);
        });
        let [Some(address), None] = &found[..] else {
            return None;
        };
        let (_, domain) = address.rsplit_once('@')?;
        DomainName::parse_typed(domain).ok()
    }
}

/// The relaxed form of a body that comes in pieces (RFC 6376, section 3.4.4),
/// each of whose lines ends with CR LF, but for the last one maybe.
///
/// ```
/// use tabellarius_mime::RelaxedBody;
///
/// let mut canonical = Vec::new();
/// let mut body = RelaxedBody::default();
/// body.push(b"a \t b \r", |bytes| canonical.extend_from_slice(bytes));
/// body.push(b"\n\r\n\r\n", |bytes| canonical.extend_from_slice(bytes));
/// canonical.extend_from_slice(body.end());
/// assert_eq!(canonical, b"a b\r\n");
/// ```
#[derive(Default)]
pub struct RelaxedBody {
    /// The line ends that wait for a line that is not empty.
    line_ends: usize,
    has_blank: bool,
    has_text: bool,
}

impl RelaxedBody {
    /// Reads `piece`, and gives `take` what is known of the relaxed form by then.
    pub fn push(&mut self, piece: &[u8], mut take: impl FnMut(&[u8])) {
        let mut rest = piece;
        while let Some(&byte) = rest.first() {
            match byte {
                b' ' | b'\t' => self.has_blank = true,
                b'\r' => {}
                b'\n' => {
                    self.line_ends += 1;
                    // Those at the end of a line go.
                    self.has_blank = false;
                }
                _ => {
                    for _ in 0..std::mem::take(&mut self.line_ends) {
                        take(CRLF);
                    }
                    if std::mem::take(&mut self.has_blank) {
                        take(b" ");
                    }
                    self.has_text = true;
                    let length = unchanged(rest);
                    take(&rest[..length]);
                    rest = &rest[length..];
                    continue;
                }
            }
            rest = &rest[1..];
        }
    }

    /// What the relaxed form ends with.
    pub fn end(self) -> &'static [u8] {
        match self.has_text {
            true => CRLF,
            false => &[],
        }
    }
}

/// How many of the first bytes of `text`, which starts with a letter, are the
/// same in the relaxed form: one space between two words is.
fn unchanged(text: &[u8]) -> usize {
    let is_letter = |at: usize| {
        let byte = text.get(at);
        byte.is_some_and(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    };
    let mut end = 0;
    loop {
        if is_letter(end) {
            end += 1;
        } else if text.get(end) == Some(&b' ') && is_letter(end + 1) {
            end += 2;
        } else {
            return end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(header: &[u8]) -> SignedFields {
        let mut reader = SignedFieldsReader::new(usize::MAX);
        reader.push(header);
        reader.finish().expect("short enough")
    }

    fn covered(parts: &[&SignedFields]) -> Vec<(&'static str, String)> {
        let mut covered = Vec::new();
        SignedFields::each(parts, |name, field| {
            covered.push((name, String::from_utf8(field.to_vec()).expect("text")));
        });
        covered
    }

    fn relaxed_body(pieces: &[&[u8]]) -> Vec<u8> {
        let (mut body, mut relaxed) = (RelaxedBody::default(), Vec::new());
        for piece in pieces {
            body.push(piece, |bytes| relaxed.extend_from_slice(bytes));
        }
        relaxed.extend_from_slice(body.end());
        relaxed
    }

    #[test]
    fn a_sealed_field_is_named_once_more_than_it_is_there() {
        for times in 0..3 {
            for &name in SEALED_FIELDS.iter().chain(COVERED_FIELDS) {
                let header: String = (0..times).map(|n| format!("{name}: {n}\r\n")).collect();
                let covered = covered(&[&read(header.as_bytes())]);
                let named = covered.iter().filter(|(named, _)| *named == name);
                let values: Vec<&str> = named.map(|(_, field)| field.as_str()).collect();
                let lower = name.to_ascii_lowercase();
                let mut expected: Vec<String> = (0..times)
                    .rev()
                    .map(|n| format!("{lower}:{n}\r\n"))
                    .collect();
                if SEALED_FIELDS.contains(&name) {
                    expected.push(String::new());
                }
                assert_eq!(values, expected, "{name}");
            }
        }
    }

    #[test]
    fn no_name_is_in_both_lists_or_twice() {
        let names = SEALED_FIELDS.iter().chain(COVERED_FIELDS);
        let all: Vec<String> = names.map(|name| name.to_ascii_lowercase()).collect();
        let once: std::collections::BTreeSet<&String> = all.iter().collect();
        assert_eq!(once.len(), all.len());
    }

    #[test]
    fn what_changes_on_the_way_or_is_not_shown_is_never_signed() {
        for name in [
            "Return-Path",
            "Received",
            "Bcc",
            "Authentication-Results",
            "DKIM-Signature",
        ] {
            assert!(!is_signed(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn a_field_is_relaxed_the_same_however_it_is_cut() {
        let header = b"subject : Re:  a\t\r\n\t b: \xc3\xa9\x0cc \r\n\
            X-Subject: no\r\n Subject: a fold of it\r\n\
            From\t:\r\n a@example.org\r\n\
            To:\r\nno field\r\nSubjects: no\r\nSubject no: no\r\n\
            A-Name-Longer-Than-Any-That-Is-Signed: no\r\n\
            To: last\r\n\r\nCc: of the body\r\n";
        let expected =
            b"subject:Re: a b: \xc3\xa9\x0cc\r\nfrom:a@example.org\r\nto:\r\nto:last\r\n";
        for at in 0..=header.len() {
            let mut reader = SignedFieldsReader::new(usize::MAX);
            let (first, second) = header.split_at(at);
            let body = [reader.push(first), reader.push(second)].concat();
            assert_eq!(body, b"Cc: of the body\r\n", "cut at {at}");
            let fields = reader.finish().expect("short enough");
            assert_eq!(fields.canonical, expected, "cut at {at}");
        }
    }

    #[test]
    fn a_header_that_is_all_of_its_message_ends_its_last_field() {
        for header in ["To: a", "To: a\r\n", "To: a\r\n\r\n"] {
            assert_eq!(read(header.as_bytes()).canonical, b"to:a\r\n", "{header:?}");
        }
    }

    #[test]
    fn the_fields_above_come_after_those_below() {
        let (above, below) = (
            read(b"List-Id: 1\r\n"),
            read(b"List-Id: 2\r\nList-Id: 3\r\n"),
        );
        let covered = covered(&[&above, &below]);
        let of_list = covered.iter().filter(|(name, _)| *name == "List-Id");
        let fields: Vec<&str> = of_list.map(|(_, field)| field.as_str()).collect();
        assert_eq!(fields, ["list-id:3\r\n", "list-id:2\r\n", "list-id:1\r\n"]);
    }

    #[test]
    fn fields_past_the_limit_are_not_kept_and_others_do_not_count() {
        let header = b"Subject: abc\r\nX-Other: abcdefgh\r\n\r\n";
        let signed = b"Subject: abc\r\n".len();
        for (most, is_read) in [(signed - 1, false), (signed, true)] {
            let mut reader = SignedFieldsReader::new(most);
            reader.push(header);
            let fields = reader.finish();
            assert_eq!(
                fields.map(|it| it.written_bytes()),
                is_read.then_some(signed)
            );
        }
        let mut reader = SignedFieldsReader::new(signed);
        reader.push(b"Subject: abc\r\n");
        reader.push(&[b'a'; 100]);
        reader.push(b"\r\nTo: a\r\n");
        assert!(reader.fields.canonical.capacity() < signed);
    }

    #[test]
    fn the_author_is_the_one_mailbox_of_the_one_from() {
        for (header, domain) in [
            ("From: a@example.org\r\n", Some("example.org")),
            (
                "FROM: \"b, c\" <a@EXAMPLE.ORG> (d)\r\n",
                Some("example.org"),
            ),
            (
                "From: a@b\u{fc}cher.example\r\n",
                Some("xn--bcher-kva.example"),
            ),
            (
                "From: \"a@example.net\"@example.org\r\n",
                Some("example.org"),
            ),
            (
                "From: \"Shop, b@example.net\"\r\n\t<a@example.org>\r\nTo: c@example.net\r\n",
                Some("example.org"),
            ),
            (
                "X-From: b@example.net\r\n From: c@example.net\r\nFrom: a@example.org\r\n",
                Some("example.org"),
            ),
            ("Subject: From: a@example.org\r\n", None),
            ("Sender: a@example.org\r\n", None),
            ("From:\r\n", None),
            ("From: a@example.org\r\nFrom:\r\n", None),
            ("From: a@example.org\r\nFrom: a@example.org\r\n", None),
            ("From: a@example.org, b@example.org\r\n", None),
            ("From: us: a@example.org;\r\n", None),
            ("From: a@[192.0.2.1]\r\n", None),
            ("From: a\r\n", None),
        ] {
            let found = SignedFields::author_domain(&[&read(header.as_bytes())]);
            let found = found.as_ref().map(DomainName::as_str);
            assert_eq!(found, domain, "{header:?}");
        }
    }

    /// RFC 6376, section 3.4.5, example 1, then the cases of section 3.4.4.
    #[test]
    fn a_body_is_relaxed_the_same_however_it_is_cut() {
        for (body, expected) in [
            (" C \r\nD \t E\r\n\r\n\r\n", " C\r\nD E\r\n"),
            ("", ""),
            ("\r\n", ""),
            (" \t\r\n \r\n", ""),
            ("  ", ""),
            ("a", "a\r\n"),
            ("a ", "a\r\n"),
            ("a\r\n \t", "a\r\n"),
            ("\r\n \r\na  b c\r\n\r\n d", "\r\n\r\na b c\r\n\r\n d\r\n"),
            ("\u{e9}\0\x0b \x0c\r\n", "\u{e9}\0\x0b \x0c\r\n"),
        ] {
            let bytes = body.as_bytes();
            for first in 0..=bytes.len() {
                for second in first..=bytes.len() {
                    let pieces = [&bytes[..first], &bytes[first..second], &bytes[second..]];
                    let relaxed = relaxed_body(&pieces);
                    assert_eq!(relaxed, expected.as_bytes(), "{body:?} {first} {second}");
                }
            }
        }
    }
}
