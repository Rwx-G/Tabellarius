//! What the parser copies of the headers of a source, bounded before it is
//! parsed.
//!
//! `mail-parser` borrows most text from the source. It copies the parameters
//! of the `Content-*` headers it always parses, whatever encodes them, and
//! the names of fields that are not UTF-8. A copy may be many times as long
//! as the text, and no limit of the parser bounds their sum. So one pass
//! over the bytes says what each field may cost, and those that cost too
//! much are hidden from the parser: a few bytes of their name change, so
//! that it is another name, which nobody asks for. The length stays, so
//! every offset does.
//!
//! The pass knows nothing of the structure. It takes any line for the start
//! of a field, bodies included, so it counts too much and never too little.
//! What it hides may then be in a body, or on the line of a boundary, which
//! must still be found: see [`renamed`]. The tests compare what the pass
//! counts with the memory the parser takes, and a message with fields hidden
//! with the same message without.
//!
//! Beside the copies, the parser keeps the buffers it decoded the longest
//! field in until the end of the parse. They are no part of the sum: they
//! take some times the length of that field, which
//! `MIME_HEADER_BLOCK_MAX_BYTES` bounds, and the tests count them.
//!
//! A boundary with a line break is hidden too, whatever it costs here. The
//! parser compares the boundary with the text after each line that starts
//! with dashes, which costs one pass as long as the boundary ends where the
//! line does. So is a boundary the parser reads otherwise than others do, for
//! the charset it names: see [`depends_on_a_charset`].

use std::ops::Range;

use mail_parser::{HeaderForm, HeaderName};
use tabellarius_types::limits::{
    MIME_HEADER_BLOCK_MAX_BYTES, MIME_HEADER_FIELD_GROWTH_MAX, MIME_HEADER_FIELDS_MAX,
    MIME_HEADER_TEXT_MAX_BYTES,
};

use crate::parameters::depends_on_a_charset;

/// The most bytes of UTF-8 a byte becomes when it is decoded: U+FFFD when it
/// does not decode, or a character of a charset of one byte.
const DECODED: usize = char::REPLACEMENT_CHARACTER.len_utf8();

/// What a parameter with a language takes beside the copies of its name: the
/// suffix the parser adds to it and the entries that name it.
const LANGUAGE: usize = 64;

/// What each start of an encoded word is counted for. It takes no such
/// memory: the parser looks for the end of the word up to a thousand bytes
/// ahead, again for each one that has none, and this bounds the time.
const WORD: usize = 256;

/// What so many small fields as may be read take together is little enough
/// not to be counted.
const SMALL: usize = MIME_HEADER_TEXT_MAX_BYTES / 4 / MIME_HEADER_FIELDS_MAX;

/// The first letter of a name that is hidden. No header that is read starts
/// with it.
const HIDDEN: u8 = b'x';

/// What the bytes of a field are, as far as their copies depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Text {
    Ascii,
    Utf8,
    /// Not UTF-8, or with encoded words in it.
    Other,
}

impl Text {
    fn of(line: &[u8]) -> Self {
        if line.is_ascii() {
            Self::Ascii
        } else if std::str::from_utf8(line).is_ok() {
            Self::Utf8
        } else {
            Self::Other
        }
    }

    /// How many times its length a copy takes. ASCII and UTF-8 are borrowed,
    /// or copied once: in lower case, or without escapes and folds.
    const fn copied(self) -> usize {
        match self {
            Self::Ascii | Self::Utf8 => 1,
            Self::Other => DECODED,
        }
    }

    /// The same for what is decoded from that copy, in the charset a
    /// parameter names. Every byte may become the longest character, those of
    /// ASCII too: ISO-2022-JP has katakana of one byte.
    const fn decoded(self) -> usize {
        self.copied() * DECODED
    }
}

/// A name that is not UTF-8, or the lines of one field from the first the
/// parser could take for the start of a header it parses.
struct Costly {
    /// Its lines, in the bytes of the source.
    lines: Range<usize>,
    /// The bytes of names that are not UTF-8.
    names: usize,
    /// How many bytes hide it at most.
    marks: usize,
    /// `None` for a name alone.
    parsed: Option<Parsed>,
}

struct Parsed {
    /// How many lines may be the start of the header.
    starts: usize,
    text: Text,
    /// Whether a parameter may be in sections or name a charset (RFC 2231):
    /// its name has a `*`.
    is_extended: bool,
    has_escapes: bool,
    words: usize,
    apostrophes: usize,
    /// The longest text that may be the name of a parameter.
    longest_name: usize,
}

impl Costly {
    /// What the parser may allocate for it.
    fn cost(&self) -> usize {
        let parsed = self
            .parsed
            .as_ref()
            .map_or(0, |parsed| parsed.cost(self.lines.len()));
        (DECODED * self.names).saturating_add(parsed)
    }

    /// Whether it costs far more than its length, which only the quadratic
    /// ones do. They are hidden in a message of any size.
    fn is_absurd(&self) -> bool {
        let length = self.lines.len();
        self.parsed.as_ref().is_some_and(|parsed| {
            parsed.cost(length)
                > length
                    .saturating_mul(MIME_HEADER_FIELD_GROWTH_MAX)
                    .saturating_add(SMALL)
        })
    }

    /// Whether what the parser takes from it may not be what is written, a
    /// line break for instance.
    fn may_be_decoded(&self) -> bool {
        self.parsed
            .as_ref()
            .is_some_and(|parsed| parsed.is_extended || parsed.has_escapes || parsed.words > 0)
    }

    /// Whether the parser would take a boundary with a line break from it, or
    /// one that others read otherwise.
    fn breaks_a_boundary(&self, source: &[u8]) -> bool {
        const BOUNDARY: &str = "boundary";
        let text = &source[self.lines.clone()];
        if !self.may_be_decoded()
            || !text
                .windows(BOUNDARY.len())
                .any(|name| name.eq_ignore_ascii_case(BOUNDARY.as_bytes()))
        {
            return false;
        }
        // Which of several starts the parser takes depends on the structure.
        if self.parsed.as_ref().is_some_and(|parsed| parsed.starts > 1) {
            return true;
        }
        let blank = blanks(text);
        let value = &text[blank + name(&text[blank..]).len() + 1..];
        depends_on_a_charset(value, BOUNDARY)
            || HeaderForm::ContentType
                .parse(value)
                .value()
                .as_content_type()
                .and_then(|parsed| parsed.attribute(BOUNDARY))
                .is_some_and(|boundary| boundary.contains('\n'))
    }

    /// Calls `mark` for every byte to write to hide it, in order.
    fn mark(&self, source: &[u8], mut mark: impl FnMut(usize, u8)) {
        let mut start = self.lines.start;
        for line in source[self.lines.clone()].split_inclusive(|&byte| byte == b'\n') {
            let blank = blanks(line);
            let name = name(&line[blank..]);
            if is_parsed(name) {
                mark(start + blank, HIDDEN);
            } else if name_costs(name) {
                for (at, byte) in renamed(name).into_iter().flatten() {
                    mark(start + blank + at, byte);
                }
            }
            start += line.len();
        }
    }
}

impl Parsed {
    fn new() -> Self {
        Self {
            starts: 0,
            text: Text::Ascii,
            is_extended: false,
            has_escapes: false,
            words: 0,
            apostrophes: 0,
            longest_name: 0,
        }
    }

    fn add(&mut self, line: &[u8]) {
        let words = line.windows(2).filter(|pair| pair == b"=?").count();
        let text = if words > 0 {
            Text::Other
        } else {
            Text::of(line)
        };
        self.words += words;
        self.text = self.text.max(text);
        self.is_extended |= line.contains(&b'*');
        self.has_escapes |= line.contains(&b'\\');
        self.apostrophes += line.iter().filter(|&&byte| byte == b'\'').count();
        let names = line.split(|byte| b";*=(\n".contains(byte));
        self.longest_name = names.map(<[u8]>::len).fold(self.longest_name, usize::max);
    }

    /// What it costs when it is `length` bytes long.
    fn cost(&self, length: usize) -> usize {
        let copied = self.text.copied();
        if !self.is_extended {
            return (copied * length).saturating_add(WORD * self.words);
        }
        // A section is decoded alone, then joined to the others and decoded
        // again.
        let copies = (copied + 2 * self.text.decoded()) * length;
        // An apostrophe ends the charset or the language of an extended
        // parameter, and the name is copied for each language.
        let name = DECODED * self.longest_name + LANGUAGE;
        copies
            .saturating_add(WORD * self.words)
            .saturating_add(self.apostrophes.saturating_mul(name))
    }
}

/// How many blanks `line` starts with: the parser reads a field after them.
fn blanks(line: &[u8]) -> usize {
    line.iter()
        .take_while(|byte| b" \t\r\x0c".contains(byte))
        .count()
}

/// The name that ends at the first colon of `line`; empty without one. The
/// colons it starts with are part of it.
fn name(line: &[u8]) -> &[u8] {
    let start = line.iter().take_while(|&&byte| byte == b':').count();
    line[start..]
        .iter()
        .position(|&byte| matches!(byte, b':' | b'\n'))
        .filter(|&end| line[start + end] == b':')
        .map_or(&[], |colon| &line[..start + colon])
}

/// Whether the parser parses the values of the field called `name` whatever
/// it is told.
fn is_parsed(name: &[u8]) -> bool {
    const ALWAYS: [HeaderName<'static>; 3] = [
        HeaderName::ContentType,
        HeaderName::ContentDisposition,
        HeaderName::ContentTransferEncoding,
    ];
    matches!(name.first(), Some(b'c' | b'C'))
        && ALWAYS.iter().any(|always| {
            name.trim_ascii_end()
                .eq_ignore_ascii_case(always.as_str().as_bytes())
        })
}

/// Whether the parser copies `name`, and enough of it to count. As many
/// small ones as are read take little.
fn name_costs(name: &[u8]) -> bool {
    DECODED * name.len() > SMALL && std::str::from_utf8(name).is_err()
}

/// The bytes that make a short name in UTF-8 out of one that is not, with
/// their places in it.
///
/// They leave every boundary the parser would find. A boundary is a text in
/// UTF-8 after two dashes, and what is written over is no part of one: the
/// first letter, which only blanks precede, and the first bytes that do not
/// decode. The colon may be the end of another boundary, one with a colon:
/// see [`Hidden::may_add_a_boundary`]. The first letter goes since what is
/// left may be the name of a header that is read.
fn renamed(name: &[u8]) -> [Option<(usize, u8)>; 2] {
    let undecodable = |from: usize| {
        std::str::from_utf8(&name[from..])
            .err()
            .map(|error| from + error.valid_up_to())
    };
    let Some(first) = undecodable(0) else {
        return [None; 2];
    };
    if name[..first].iter().all(|&byte| byte == b':') {
        // A colon would be one of those a name may start with.
        let next = undecodable(first + 1);
        return [Some((first, HIDDEN)), next.map(|next| (next, b':'))];
    }
    let letter = name[0].is_ascii_alphanumeric().then_some((0, HIDDEN));
    [letter, Some((first, b':'))]
}

/// Calls `each` for everything in `source` that costs something, in order.
fn costs(source: &[u8], mut each: impl FnMut(Costly)) {
    let mut open: Option<Costly> = None;
    let mut start = 0;
    for line in source.split_inclusive(|&byte| byte == b'\n') {
        if !matches!(line.first(), Some(b' ' | b'\t'))
            && let Some(field) = open.take()
        {
            each(field);
        }
        let lines = start..start + line.len();
        start = lines.end;
        let name = name(&line[blanks(line)..]);
        let is_start = is_parsed(name);
        let is_copied = !is_start && name_costs(name);
        if is_copied && open.is_none() {
            // A longer one ends past the limit on headers and is skipped.
            if name.len() <= MIME_HEADER_BLOCK_MAX_BYTES {
                each(Costly {
                    lines,
                    names: name.len(),
                    marks: renamed(name).len(),
                    parsed: None,
                });
            }
            continue;
        }
        if is_start && open.is_none() {
            open = Some(Costly {
                lines: lines.clone(),
                names: 0,
                marks: 0,
                parsed: Some(Parsed::new()),
            });
        }
        let Some(field) = &mut open else {
            continue;
        };
        field.lines.end = lines.end;
        if is_copied {
            field.names += name.len();
            field.marks += renamed(name).len();
        }
        if let Some(parsed) = &mut field.parsed {
            parsed.add(line);
            parsed.starts += usize::from(is_start);
            field.marks += usize::from(is_start);
        }
    }
    if let Some(field) = open {
        each(field);
    }
}

/// The fields of a source that are hidden from the parser.
///
/// There may be millions, in the body of a hostile message: five bytes each,
/// in lists that never grow.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Hidden {
    /// The bytes that hide them, in order.
    places: Vec<u32>,
    /// What to write there, then what was there.
    bytes: Vec<u8>,
    adds_colons: bool,
}

/// What the fields cost from one power of two to the next.
#[derive(Debug, Clone, Copy, Default)]
struct Class {
    cost: usize,
    marks: usize,
}

impl Hidden {
    /// Hides fields of `source`: the absurd ones and those that break a
    /// boundary, then the most expensive ones until the others cost no more
    /// than `allowed`.
    pub(crate) fn of(source: &[u8], allowed: usize) -> Self {
        let mut classes = [Class::default(); usize::BITS as usize];
        // Those that may be hidden whatever the others cost.
        let mut apart = 0;
        costs(source, |field| {
            if field.is_absurd() || field.may_be_decoded() {
                apart += field.marks;
            }
            if field.cost() > SMALL && !field.is_absurd() {
                let class = &mut classes[field.cost().ilog2() as usize];
                class.cost = class.cost.saturating_add(field.cost());
                class.marks += field.marks;
            }
        });
        let mut below = 0_usize;
        let mut last = usize::BITS;
        for (power, class) in (0..).zip(classes) {
            if below.saturating_add(class.cost) > allowed {
                last = power;
                break;
            }
            below += class.cost;
        }
        let mut hidden = Self::default();
        if last == usize::BITS && apart == 0 {
            return hidden;
        }
        let hiding = classes.iter().skip(last as usize);
        let marks = apart + hiding.map(|class| class.marks).sum::<usize>();
        hidden.places.reserve_exact(marks);
        hidden.bytes.reserve_exact(marks);
        // Of those that cost about the same, the first ones stay.
        let mut room = allowed - below;
        costs(source, |field| {
            let cost = field.cost();
            let hide = field.is_absurd()
                || cost > SMALL
                    && match cost.ilog2().cmp(&last) {
                        std::cmp::Ordering::Less => false,
                        std::cmp::Ordering::Greater => true,
                        std::cmp::Ordering::Equal => match room.checked_sub(cost) {
                            Some(left) => {
                                room = left;
                                false
                            }
                            None => true,
                        },
                    };
            // Asked last: those the parser would take too long for are
            // hidden by then.
            if hide || field.breaks_a_boundary(source) {
                field.mark(source, |at, byte| hidden.add(at, byte));
            }
        });
        hidden
    }

    fn add(&mut self, at: usize, byte: u8) {
        // A source is never longer: `MIME_SOURCE_MAX_BYTES`.
        if let Ok(place) = u32::try_from(at) {
            self.places.push(place);
            self.bytes.push(byte);
            self.adds_colons |= byte == b':';
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.places.is_empty()
    }

    /// Hides them in `source`, or gives it its bytes back the second time.
    pub(crate) fn swap(&mut self, source: &mut [u8]) {
        for (&place, byte) in self.places.iter().zip(&mut self.bytes) {
            std::mem::swap(&mut source[place as usize], byte);
        }
    }

    /// The first that is at `start` or after it.
    fn next(&self, start: usize) -> usize {
        self.places
            .partition_point(|&place| (place as usize) < start)
    }

    /// Whether one of them is in `range`.
    pub(crate) fn touches(&self, range: &Range<usize>) -> bool {
        self.places
            .get(self.next(range.start))
            .is_some_and(|&place| (place as usize) < range.end)
    }

    /// Whether the field called `name` at `start` is a header the parser
    /// parses, whose loss is one, unlike that of a name nobody asks for.
    /// Asked while they are hidden.
    pub(crate) fn describes_part(&self, name: &str, start: usize) -> bool {
        let place = self.next(start);
        self.places
            .get(place)
            .is_some_and(|&place| place as usize == start)
            && name.get(1..).is_some_and(|rest| {
                is_parsed(&[&self.bytes[place..=place], rest.as_bytes()].concat())
            })
    }

    /// Whether the parser may take the line of a hidden name for that of
    /// `boundary`.
    pub(crate) fn may_add_a_boundary(&self, boundary: &str) -> bool {
        self.adds_colons && boundary.contains(':')
    }
}

#[cfg(test)]
#[path = "../tests/support/memory.rs"]
mod memory;

#[cfg(test)]
mod tests {
    use std::env;
    use std::process::Command;

    use tabellarius_types::limits::{MIME_DEPTH_MAX, MIME_PARTS_MAX};

    use super::*;
    use crate::choice::Choice;

    /// The length of the sources that are measured: a mebibyte of memory is
    /// a small part of what one of them may take.
    const LENGTH: usize = 3_000_000;

    /// What the count may miss: the small fields, and the pages an allocator
    /// rounds to.
    const MISSED: usize = 1024 * 1024;

    /// What the parser may take for the text of the fields of `source`: the
    /// copies of all, and the buffers for the longest.
    fn counted(source: &[u8]) -> usize {
        let mut copies = 0;
        let mut buffers = 0;
        costs(source, |field| {
            copies += field.cost();
            if let Some(parsed) = &field.parsed {
                // They take no memory.
                copies -= WORD * parsed.words;
                // Twice: `encoding_rs` is given room for the longest text
                // beside the one that is there.
                let decoded = if parsed.is_extended {
                    2 * parsed.text.decoded()
                } else {
                    0
                };
                buffers = buffers.max(field.lines.len() * (parsed.text.copied() + decoded));
            }
        });
        copies + buffers
    }

    /// As many parts as fit, or messages in parts, each with this `field`.
    fn parts_with(separator: &[u8], field: &[u8]) -> Vec<u8> {
        let mut source = b"Content-Type: multipart/mixed; boundary=b\n\n".to_vec();
        while source.len() < LENGTH {
            source.extend_from_slice(separator);
            source.extend_from_slice(field);
        }
        source
    }

    const PART: &[u8] = b"\n--b\n";
    const MESSAGE: &[u8] = b"\n--b\nContent-Type: message/rfc822\n\n";

    /// The fields that take the most of the parser that is known of.
    fn worst() -> Vec<Vec<u8>> {
        let field = |start: &[u8], piece: &[u8], count: usize, end: &[u8]| {
            [start, &piece.repeat(count), end, b"\n"].concat()
        };
        let undecodable = field(
            b"Content-Type: a/b; a*0*=tis-620''",
            b"\xff",
            900_000,
            b"; a*1*=b",
        );
        let words = b"=?tis-620?b?////////////////?=";
        let languages = [b"Content-Type: a/b; ", &[b'a'; 20][..], b"*=x'y'"].concat();
        vec![
            parts_with(PART, &undecodable),
            parts_with(MESSAGE, &undecodable),
            // ASCII that is katakana, and the same after escapes the parser
            // takes out of a copy. In quotes, since the escape has the start
            // of a comment.
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(I",
                    b"1",
                    900_000,
                    b"\"; a*1*=b",
                ),
            ),
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(B\x1b(I",
                    b"1",
                    900_000,
                    b"\"; a*1*=b",
                ),
            ),
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(B\x1b(I",
                    &[&[0xff; 50][..], b";"].concat(),
                    900_000 / 51,
                    b"\"; a*1*=b",
                ),
            ),
            // One whose text is on the line after its name.
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b;\n a*0*=tis-620''",
                    b"\xff",
                    900_000,
                    b"; a*1*=b",
                ),
            ),
            // Text in UTF-8, copied for its escape before it is decoded.
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=tis-620''x\\x",
                    "\u{e9}".as_bytes(),
                    500_000,
                    b"; a*1*=b",
                ),
            ),
            // The same without what else it is counted for: short, so the
            // buffers are small, and with semicolons, so nothing in it may be
            // the long name of a parameter.
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=\"tis-620''x\\x",
                    format!("{};", "\u{e9}".repeat(50)).as_bytes(),
                    400,
                    b"\"; a*1*=b",
                ),
            ),
            // The same in ASCII, all of it katakana.
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(I",
                    format!("{};", "1".repeat(50)).as_bytes(),
                    400,
                    b"\"; a*1*=b",
                ),
            ),
            // And with nothing in it that decodes.
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(I",
                    &[&[0xff; 50][..], b";"].concat(),
                    400,
                    b"\"; a*1*=b",
                ),
            ),
            // Headers that end at a line folded onto a blank one.
            parts_with(MESSAGE, &[&undecodable[..], b"foo\n \n"].concat()),
            parts_with(
                PART,
                &field(
                    b"Content-Type: a/b; a*0*=tis-620''",
                    words,
                    30_000,
                    b"; a*1*=b",
                ),
            ),
            parts_with(
                PART,
                &field(b"Content-Type: a/b; a=\"", b"\xff", 900_000, b"\""),
            ),
            parts_with(PART, &field(b"Content-Type: a/b; a=", b"\\x", 400_000, b"")),
            parts_with(PART, &field(b"Content-Type: a/b; ", b"A", 900_000, b"=b")),
            parts_with(PART, &field(&languages, b";=y'y'", 100, b"")),
            parts_with(PART, &field(b"", b"\xff", 900_000, b":")),
        ]
    }

    impl Choice {
        fn repeated(&mut self, pieces: &[&[u8]], longest: usize) -> Vec<u8> {
            let piece = self.of(pieces);
            let length = 1 << self.below(longest.ilog2() as usize + 1);
            piece.repeat(length / piece.len() + 1)
        }

        fn field(&mut self) -> Vec<u8> {
            if self.below(4) == 0 {
                self.any_field()
            } else {
                self.parameters()
            }
        }

        /// A field whose parameters are in every form that makes them
        /// longer.
        fn parameters(&mut self) -> Vec<u8> {
            const TEXTS: &[&[u8]] = &[
                b"x",
                b"\xff",
                b"%FF",
                b"%41",
                b"%",
                b"\\x",
                b"x\n ",
                "\u{e01}".as_bytes(),
                "\\\u{e9}".as_bytes(),
                b"=?tis-620?b?////////////////?=",
                b"=?utf-8?q?=ff=ff=ff?= ",
                b"1",
                b"\x1b(B\x1b(I1",
                b"\x0e",
                b"\x81",
            ];
            let mut field = self
                .of(&[
                    b"Content-Type: a/b",
                    b"CONTENT-TYPE : a/b",
                    b"Content-Disposition: a",
                    b"Subject: x\n Content-Type: a/b",
                ])
                .to_vec();
            // Many short ones, or few long ones.
            let many = self.below(2) == 0;
            let longest = if many { 1 << 9 } else { 1 << 19 };
            let mut parameters = Vec::new();
            for _ in 0..1 + self.below(3) {
                let name = self.repeated(&[b"a", b"A", b"\xff"], longest);
                let form = self.of(&[b"=", b"*0=", b"*=", b"*0*="]);
                let start = self.of(&[
                    b"",
                    b"tis-620''",
                    b"utf-7''",
                    b"iso-2022-jp''\x1b(I",
                    b"shift_jis''",
                    b"gb18030''",
                    b"x'y'",
                ]);
                let quote = self.of(&[b"", b"\""]);
                let text = self.repeated(TEXTS, longest);
                parameters.extend([&b"; "[..], &name, form, quote, start, &text, quote].concat());
                match self.below(4) {
                    0 => parameters.extend(self.repeated(&[b";=y'y'"], 1 << 12)),
                    1 => parameters.extend([&b"; "[..], &name, b"*1*=b"].concat()),
                    _ => {}
                }
            }
            let times = if many { 1 + self.below(400) } else { 1 };
            field.extend(parameters.repeat(times));
            field.push(b'\n');
            field
        }

        /// A field out of what the parser of parameters tells apart, in any
        /// order, as short and as long as they come.
        fn any_field(&mut self) -> Vec<u8> {
            const STARTS: &[&[u8]] = &[
                b"Content-Type: a/b; ",
                b"Content-Type: a/b; a*0*=tis-620''",
                b"Content-Type: a/b; a*=x'y'",
                b"content-disposition : attachment; a=\"",
                b"Content-Transfer-Encoding: ",
                b"DKIM-Signature: ",
                b"Organization: ",
                b"Subject: \n Content-Type: a/b; ",
                b"\n x\n \tContent-Type: a/b;",
                b"\xff",
                b"foo\n \nContent-Type: message/rfc822\n\n",
            ];
            const PIECES: &[&[u8]] = &[
                b";",
                b"a",
                b"A",
                b"*",
                b"=",
                b"*=",
                b"*0*=",
                b"*1=",
                b"*2*=",
                b"'",
                b"x'y'",
                b";=y'y'",
                b";a*=x'y'z",
                b"\"",
                b"\\x",
                b"\xff",
                b"\xff:",
                b"%41",
                b"%FF",
                b"%",
                b"\n ",
                b"\n \n",
                b"(x)",
                b"(",
                b")",
                b"/",
                b" ",
                b"tis-620''",
                b"utf-7''",
                b"utf-16''",
                b"iso-2022-jp''\x1b(I",
                b"\x1b(I1",
                b"big5''",
                b"=?tis-620?b?////////////////?=",
                b"=?utf-8?q?=ff=ff=ff?=",
                b"\n Content-Type:",
                "\u{e01}".as_bytes(),
            ];
            let mut field = self.of(STARTS).to_vec();
            for _ in 0..1 + self.below(5) {
                let mut piece = self.of(PIECES).to_vec();
                if self.below(2) == 0 {
                    piece.extend_from_slice(self.of(PIECES));
                }
                // One field is as long as its header may be, or far less.
                let length = 1 << self.below(20);
                field.extend(piece.repeat(length / piece.len() + 1));
            }
            field.push(b'\n');
            field
        }

        fn source(&mut self) -> Vec<u8> {
            let separator = self.of(&[PART, MESSAGE, b"Content-ID: <a>\n"]);
            let mut source = parts_with(separator, &self.field());
            source.truncate(LENGTH / 2);
            let field = self.field();
            while source.len() < LENGTH {
                source.extend_from_slice(separator);
                source.extend_from_slice(&field);
            }
            source
        }
    }

    /// Names the test to the process it starts.
    const MEASURES: &str = "TABELLARIUS_MIME_MEASURES_GROWTH";

    /// The count is compared with the memory the parser takes, never with a
    /// second model of the parser.
    #[test]
    fn a_parse_takes_no_more_than_what_was_counted() {
        if env::var_os(MEASURES).is_none() {
            let output = Command::new(env::current_exe().expect("this test"))
                .args(["--exact", "--nocapture"])
                .arg("growth::tests::a_parse_takes_no_more_than_what_was_counted")
                .env(MEASURES, "1")
                .envs(memory::GIVE_BACK)
                .output()
                .expect("the test starts again");
            let shown = String::from_utf8_lossy(&output.stdout);
            let problem = String::from_utf8_lossy(&output.stderr);
            assert!(shown.contains("1 passed"), "{shown}{problem}");
            return;
        }
        let mut choice = Choice(0x2545_f491_4f6c_dd1d);
        let mut sources = worst();
        sources.extend((0..15).map(|_| choice.source()));
        let mut grown = 0;
        for (round, source) in sources.into_iter().enumerate() {
            for allowed in [MIME_HEADER_TEXT_MAX_BYTES, usize::MAX] {
                let mut source = source.clone();
                let mut hidden = Hidden::of(&source, allowed);
                hidden.swap(&mut source);
                let counted = counted(&source);
                let parser = crate::read::parser(MIME_DEPTH_MAX, MIME_PARTS_MAX);
                let (parsed, peak) = memory::peak_of(|| parser.parse(&source));
                drop(parsed);
                assert!(
                    peak <= counted + MISSED,
                    "round {round}: {peak} bytes, {counted} counted: {:?}",
                    String::from_utf8_lossy(&source[..400])
                );
                grown = grown.max(peak);
            }
        }
        // The measure sees what is there to be seen.
        assert!(grown > 10 * LENGTH, "{grown}");
    }

    #[test]
    fn what_is_hidden_comes_back() {
        let mut choice = Choice(0x9e37_79b9_7f4a_7c15);
        for _ in 0..10 {
            let source = choice.source();
            let mut hidden = Hidden::of(&source, 0);
            assert!(!hidden.is_empty());
            let mut changed = source.clone();
            hidden.swap(&mut changed);
            assert_ne!(changed, source);
            hidden.swap(&mut changed);
            assert!(changed == source);
        }
    }

    #[test]
    fn the_most_expensive_fields_are_hidden_first() {
        let field = |length: usize| format!("Content-Type: a/b; a={}\n", "x".repeat(length));
        let source = [field(5_000), field(1_000), field(1_001), field(9_000)].concat();
        let starts: Vec<usize> = source.match_indices("Content").map(|(at, _)| at).collect();
        let hidden = |allowed: usize| {
            let hidden = Hidden::of(source.as_bytes(), allowed);
            let names = hidden.places.iter();
            let names = names.map(|&at| starts.iter().position(|&start| start == at as usize));
            names.collect::<Option<Vec<usize>>>().expect("a field")
        };
        assert_eq!(hidden(source.len()), []);
        assert_eq!(hidden(source.len() - 1), [3]);
        assert_eq!(hidden(7_000), [0, 3]);
        assert_eq!(hidden(2_000), [0, 2, 3]);
        assert_eq!(hidden(100), [0, 1, 2, 3]);
    }

    #[test]
    fn what_takes_the_parser_long_is_hidden_with_what_takes_memory() {
        let words = b"=?x?q? ".repeat(150_000);
        let source = [&b"Content-Type: a/b; a="[..], &words, b"\n"].concat();
        assert!(!Hidden::of(&source, MIME_HEADER_TEXT_MAX_BYTES).is_empty());
    }

    #[test]
    fn a_boundary_with_a_line_break_is_hidden_wherever_its_field_starts() {
        let boundary = "Content-Type: multipart/mixed; boundary*=''%0A\n";
        for (source, places) in [
            (boundary.to_owned(), 1),
            (format!("Subject: x\n {boundary}"), 1),
            // The second starts a part when a boundary is on the first line.
            // Read from the first, the boundary is another.
            (format!("Content-Type: --a; boundary=b\n {boundary}"), 2),
        ] {
            let hidden = Hidden::of(source.as_bytes(), usize::MAX);
            assert_eq!(hidden.places.len(), places, "{source:?}");
        }
    }

    #[test]
    fn small_fields_are_never_hidden() {
        let source = "Content-Type: text/plain; charset=utf-8\n".repeat(1_000);
        assert!(Hidden::of(source.as_bytes(), 0).is_empty());
        let names = b" \xff:\n".repeat(1_000);
        assert!(Hidden::of(&names, 0).is_empty());
        // Nor in a field that is.
        let field = format!("Content-Type: a/b; a={}\n", "x".repeat(100));
        let source = [field.as_bytes(), &names].concat();
        assert_eq!(Hidden::of(&source, 0).places, [0]);
    }

    #[test]
    fn a_name_that_is_hidden_is_short_and_none_that_is_read() {
        let long = [0xff; 100];
        for (start, expected) in [
            (&b""[..], &b"x"[..]),
            (b"\xffabc", b"xabc"),
            (b"::", b"::x"),
            (b"Subject", b"xubject"),
            (b"Content-Type", b"xontent-Type"),
            (b"--b ", b"--b "),
            (b"\xc3\xa9", b"\xc3\xa9"),
            // The start of a character that is cut.
            (b"a\xe2\x82", b"x"),
        ] {
            let mut source = [start, &long, b"x: value\n"].concat();
            let written = source.clone();
            let mut hidden = Hidden::of(&source, 0);
            hidden.swap(&mut source);
            assert_eq!(name(&source), expected, "{start:?}");
            assert!(!hidden.describes_part("x", 0));
            hidden.swap(&mut source);
            assert_eq!(source, written);
        }
    }

    #[test]
    fn the_lists_of_what_is_hidden_never_grow() {
        let name = [&[0xff; SMALL / DECODED + 1][..], b":\n "].concat();
        for piece in [&name[..], b"Content-Type:\n "] {
            let source = piece.repeat(100_000);
            let hidden = Hidden::of(&source, 0);
            assert!(hidden.places.len() >= 100_000);
            // Nothing was moved to make room.
            assert!(hidden.places.capacity() <= 2 * 100_000);
            assert!(hidden.bytes.capacity() <= 2 * 100_000);
        }
    }
}
