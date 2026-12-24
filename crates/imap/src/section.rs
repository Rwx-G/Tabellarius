//! Finds the bytes a client asks for in a message, and gives them a write at a
//! time: between two writes a session keeps a place in them and no byte.

use std::ops::Range;

use tabellarius_mime::{Decoding, Stretches};
use tabellarius_store::{MessageBytes, PartContent, StoreError};
use tabellarius_types::limits::{IMAP_READ_CHUNK_BYTES, IMAP_READ_CHUNKS_MAX};

use crate::fetch::{BodyForm, BodyItem, SectionText};
use crate::outline::{Outline, Part};

/// The bytes of a stored message, from wherever they are read.
pub(crate) type Source<'a> = dyn Stretches<Error = StoreError> + 'a;

/// Those of its blob.
pub(crate) struct InBlob<'a, 'b>(pub(crate) &'a mut MessageBytes<'b>);

impl Stretches for InBlob<'_, '_> {
    type Error = StoreError;

    fn at(&mut self, position: u64) -> Result<&[u8], StoreError> {
        self.0.at(position)
    }
}

/// Those in memory, which can always be read.
pub(crate) struct InMemory<'a>(pub(crate) &'a [u8]);

impl Stretches for InMemory<'_> {
    type Error = StoreError;

    fn at(&mut self, position: u64) -> Result<&[u8], StoreError> {
        let Ok(stretch) = self.0.at(position);
        Ok(stretch)
    }
}

/// Why a section is not read further now.
pub(crate) enum Halted {
    /// The job read all it may. The next one goes on from there.
    Spent,
    Failed(StoreError),
}

/// The bytes one job reads: so many chunks of the blob at most, wherever they
/// are, so that no job is long.
pub(crate) struct Metered<'a> {
    bytes: &'a mut Source<'a>,
    chunk_bytes: u64,
    /// The chunk at hand.
    chunk: Option<u64>,
    left: u32,
}

impl<'a> Metered<'a> {
    pub(crate) fn new(bytes: &'a mut Source<'a>) -> Self {
        Self::by_chunks(bytes, IMAP_READ_CHUNK_BYTES, IMAP_READ_CHUNKS_MAX)
    }

    /// With at most `chunks` of `chunk_bytes` each.
    pub(crate) fn by_chunks(bytes: &'a mut Source<'a>, chunk_bytes: u64, chunks: u32) -> Self {
        Self {
            bytes,
            chunk_bytes,
            chunk: None,
            left: chunks,
        }
    }

    pub(crate) fn is_spent(&self) -> bool {
        self.left == 0
    }

    /// The bytes at `position` in its chunk, for which there is room or not.
    fn in_chunk(&mut self, position: u64) -> Result<&[u8], StoreError> {
        let chunk = position / self.chunk_bytes;
        if self.chunk != Some(chunk) {
            self.chunk = Some(chunk);
            self.left = self.left.saturating_sub(1);
        }
        let most = self.chunk_bytes - position % self.chunk_bytes;
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        let stretch = self.bytes.at(position)?;
        Ok(&stretch[..stretch.len().min(most)])
    }
}

impl Stretches for Metered<'_> {
    type Error = Halted;

    fn at(&mut self, position: u64) -> Result<&[u8], Halted> {
        if self.is_spent() && self.chunk != Some(position / self.chunk_bytes) {
            return Err(Halted::Spent);
        }
        self.in_chunk(position).map_err(Halted::Failed)
    }
}

/// The same bytes for what is short and has to be read whole: it is counted
/// and not stopped.
pub(crate) struct Unstopped<'a, 'b>(pub(crate) &'a mut Metered<'b>);

impl Stretches for Unstopped<'_, '_> {
    type Error = StoreError;

    fn at(&mut self, position: u64) -> Result<&[u8], StoreError> {
        self.0.in_chunk(position)
    }
}

/// The parts of a message, as a client numbers them.
#[derive(Clone, Copy)]
pub(crate) struct Parts<'a>(pub(crate) &'a Outline);

impl<'a> Parts<'a> {
    pub(crate) fn get(self, part: usize) -> Option<Part<'a>> {
        self.0.get(part)
    }

    /// Those in `part` whose bytes are in the blob, in order. A message that
    /// was encoded is one file to a client: RFC 2046 (section 5.2.1) allows
    /// none, and its bytes stand nowhere as they are.
    pub(crate) fn inside(self, part: usize) -> impl Iterator<Item = usize> + 'a {
        // A part comes after the one it is in.
        (part + 1..self.0.len()).filter(move |place| {
            let found = self.0.get(*place);
            found.is_some_and(|found| found.is_in_blob && found.parent == Some(part))
        })
    }

    /// The part `place` is in, and the one after it there.
    pub(crate) fn around(self, place: usize) -> Option<(usize, Option<usize>)> {
        let parent = self.get(place)?.parent?;
        let outer = self.get(parent).filter(|_| parent < place)?;
        // A message holds one part, whatever a row says.
        let is_multipart = outer.content == PartContent::Multipart;
        let next = is_multipart.then(|| self.inside_after(parent, place));
        Some((parent, next.flatten()))
    }

    fn inside_after(self, part: usize, place: usize) -> Option<usize> {
        (place + 1..self.0.len()).find(|next| {
            let found = self.0.get(*next);
            found.is_some_and(|found| found.is_in_blob && found.parent == Some(part))
        })
    }

    /// The part at the top of the message that `part` holds, if it holds one a
    /// client can look into.
    pub(crate) fn message_in(self, part: usize) -> Option<usize> {
        let holds = self.get(part)?.content == PartContent::Message;
        holds.then(|| self.inside(part).next()).flatten()
    }

    /// The part `number` of the message whose part at the top is `top`.
    fn of_message(self, top: usize, number: u32) -> Option<usize> {
        if self.get(top)?.content == PartContent::Multipart {
            self.of_multipart(top, number)
        } else {
            (number == 1).then_some(top)
        }
    }

    fn of_multipart(self, part: usize, number: u32) -> Option<usize> {
        self.inside(part).nth((number as usize).checked_sub(1)?)
    }

    /// The part `path` leads to.
    fn find(self, path: &[u32]) -> Option<usize> {
        let (first, rest) = path.split_first()?;
        rest.iter()
            .try_fold(self.of_message(0, *first)?, |part, number| {
                match self.get(part)?.content {
                    PartContent::Multipart => self.of_multipart(part, *number),
                    PartContent::Message => self.of_message(self.message_in(part)?, *number),
                    PartContent::Leaf => None,
                }
            })
    }
}

/// The bytes left to give of a body, all of which were found to be whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Text {
    reading: Reading,
    pub(crate) left: u64,
}

/// A place in the bytes of a section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reading {
    Decoding(Decoding),
    Fields(Fields),
}

/// What there is of an item, before any byte of it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// The message has no such part.
    Nothing,
    /// Nobody knows how to decode the part.
    UnknownEncoding,
    There(Measure),
}

/// Finds `item` in a message of `size` bytes.
pub(crate) fn find(item: &BodyItem, parts: Parts<'_>, size: u64) -> Found {
    let Some((range, encoding)) = place(item, parts, size) else {
        return Found::Nothing;
    };
    let reading = match (&item.section.text, encoding) {
        (SectionText::Fields { .. }, _) => Reading::Fields(Fields::new(range)),
        (_, None) => Reading::Decoding(Decoding::raw(range)),
        (_, Some(encoding)) => match Decoding::new(encoding, range) {
            Some(decoding) => Reading::Decoding(decoding),
            None => return Found::UnknownEncoding,
        },
    };
    Found::There(Measure::new(item, reading))
}

/// The reading of all of an item, so that its length is known and none of it
/// is damaged before its first byte is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Measure {
    reading: Reading,
    /// The bytes to go past before the first one wanted.
    before: u64,
    /// Where that one is, once it is known.
    start: Option<Reading>,
    wanted: u64,
    /// Those not found yet of the ones wanted.
    left: u64,
}

impl Measure {
    fn new(item: &BodyItem, mut reading: Reading) -> Self {
        let (origin, wanted) = match item.partial {
            Some((origin, count)) => (u64::from(origin), u64::from(count)),
            None => (0, u64::MAX),
        };
        // What is stored as it is given needs no reading to be gone past.
        let before = match &mut reading {
            Reading::Decoding(decoding) => decoding.skip_unread(origin),
            Reading::Fields(_) => origin,
        };
        Self {
            reading,
            before,
            start: None,
            wanted,
            left: wanted,
        }
    }

    /// Reads on, up to the end or to that of the job: the next one goes on
    /// from there. `item` is the one it was made for.
    pub(crate) fn go_on(
        &mut self,
        item: &BodyItem,
        bytes: &mut Metered<'_>,
    ) -> Result<Text, Halted> {
        let start = match self.start {
            Some(start) => start,
            None => {
                self.reading.pass(item, bytes, &mut self.before)?;
                *self.start.insert(self.reading)
            }
        };
        self.reading.pass(item, bytes, &mut self.left)?;
        Ok(Text {
            reading: start,
            left: self.wanted - self.left,
        })
    }
}

/// Where the bytes of `item` are, and the encoding to undo.
fn place<'a>(
    item: &BodyItem,
    parts: Parts<'a>,
    size: u64,
) -> Option<(Range<u64>, Option<&'a str>)> {
    let section = &item.section;
    let is_decoded = matches!(item.form, BodyForm::Binary | BodyForm::BinarySize);
    // The part whose header and body a text of a message is of, and where that
    // message ends.
    let (top, end) = if section.path.is_empty() {
        if section.text == SectionText::Whole {
            return Some((0..size, None));
        }
        (0, size)
    } else {
        let found = parts.find(&section.path)?;
        let part = parts.get(found)?;
        match section.text {
            SectionText::Whole => {
                let is_leaf =
                    parts.message_in(found).is_none() && part.content != PartContent::Multipart;
                let encoding = (is_decoded && is_leaf).then_some(part.encoding);
                return Some((part.body, encoding));
            }
            SectionText::Mime => return Some((part.header, None)),
            _ => (parts.message_in(found)?, part.body.end),
        }
    };
    let header = parts.get(top)?.header;
    let range = match section.text {
        SectionText::Text => header.end..end.max(header.end),
        _ => header,
    };
    Some((range, None))
}

impl Text {
    /// Adds the next bytes to `out`, at most `most`, or fewer when the job is
    /// to end. `item` is the one it was found for.
    pub(crate) fn give(
        &mut self,
        item: &BodyItem,
        bytes: &mut Metered<'_>,
        most: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Halted> {
        let most = usize::try_from(self.left).unwrap_or(usize::MAX).min(most);
        let start = out.len();
        let read = self.reading.read(item, bytes, most, out);
        self.left -= (out.len() - start) as u64;
        read
    }
}

impl Reading {
    /// Adds `most` bytes to `out`, or all there are.
    fn read(
        &mut self,
        item: &BodyItem,
        bytes: &mut Metered<'_>,
        most: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Halted> {
        let full = out.len() + most;
        while out.len() < full {
            let room = full - out.len();
            let given = match self {
                Reading::Decoding(decoding) => decoding.decode(bytes, room, out)?,
                Reading::Fields(fields) => fields.read(is_wanted(item), bytes, room, out)?,
            };
            if given == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Goes past `left` bytes, and has it say how many remain: some when there
    /// are no more.
    fn pass(
        &mut self,
        item: &BodyItem,
        bytes: &mut Metered<'_>,
        left: &mut u64,
    ) -> Result<(), Halted> {
        if let Reading::Decoding(decoding) = self {
            return decoding.pass(bytes, left);
        }
        const PIECE_BYTES: usize = 4 * 1024;
        let mut piece = Vec::new();
        while *left > 0 {
            piece.clear();
            let most = usize::try_from(*left).unwrap_or(usize::MAX);
            let read = self.read(item, bytes, most.min(PIECE_BYTES), &mut piece);
            *left -= piece.len() as u64;
            read?;
            if piece.is_empty() {
                break;
            }
        }
        Ok(())
    }
}

/// Whether `item` names a field, or asks for all but those it names.
fn is_wanted(item: &BodyItem) -> impl Fn(&[u8]) -> bool {
    move |name| match &item.section.text {
        SectionText::Fields { names, others } => {
            let is_named = names.iter().any(|named| named.eq_ignore_ascii_case(name));
            is_named != *others
        }
        _ => true,
    }
}

/// The fields of a header, of which some are given as they are written, up to
/// a place in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fields {
    position: u64,
    end: u64,
    /// Whether the field the position is in is given: nothing before the first
    /// one.
    is_given: Option<bool>,
    is_at_line_start: bool,
}

impl Fields {
    pub(crate) fn new(range: Range<u64>) -> Self {
        Self {
            position: range.start,
            end: range.end,
            is_given: None,
            is_at_line_start: true,
        }
    }

    /// Adds at most `most` bytes to `out` of the fields whose names are
    /// `wanted`, and says how many: none once the header is over. Its empty
    /// line goes with any of them. Those added before an error are given, and
    /// what comes next goes on from there.
    pub(crate) fn read<S: Stretches + ?Sized>(
        &mut self,
        wanted: impl Fn(&[u8]) -> bool,
        bytes: &mut S,
        most: usize,
        out: &mut Vec<u8>,
    ) -> Result<usize, S::Error> {
        let start = out.len();
        while out.len() - start < most && self.position < self.end {
            if self.is_at_line_start {
                self.is_given = Some(match line_at(bytes, self.position, self.end)? {
                    // Before any field, it is of none.
                    Line::Continued => self.is_given.unwrap_or_else(|| wanted(b"")),
                    Line::Empty => true,
                    Line::Field(name) => wanted(&name),
                });
                self.is_at_line_start = false;
            }
            let left = usize::try_from(self.end - self.position).unwrap_or(usize::MAX);
            let stretch = bytes.at(self.position)?;
            let stretch = &stretch[..stretch.len().min(left)];
            if stretch.is_empty() {
                self.position = self.end;
                break;
            }
            let line = stretch.iter().position(|byte| *byte == b'\n');
            let mut length = line.map_or(stretch.len(), |line| line + 1);
            if self.is_given == Some(true) {
                length = length.min(most - (out.len() - start));
                out.extend_from_slice(&stretch[..length]);
            }
            self.is_at_line_start = stretch[length - 1] == b'\n';
            self.position += length as u64;
        }
        Ok(out.len() - start)
    }
}

/// Where the last field of each of `names` is in the header in `range`, the
/// name of the field included: the one that counts of several, as for the row.
pub(crate) fn last_fields<const COUNT: usize>(
    range: Range<u64>,
    names: &[&[u8]; COUNT],
    bytes: &mut Source<'_>,
) -> Result<[Option<Range<u64>>; COUNT], StoreError> {
    let mut found = [const { None }; COUNT];
    let mut current = None;
    let mut position = range.start;
    while position < range.end {
        let start = position;
        let is_continued = match line_at(bytes, start, range.end)? {
            Line::Continued => true,
            Line::Empty => break,
            Line::Field(name) => {
                let mut names = names.iter();
                current = names.position(|named| named.eq_ignore_ascii_case(&name));
                false
            }
        };
        loop {
            let left = usize::try_from(range.end - position).unwrap_or(usize::MAX);
            let stretch = bytes.at(position)?;
            let stretch = &stretch[..stretch.len().min(left)];
            let line = stretch.iter().position(|byte| *byte == b'\n');
            position += line.map_or(stretch.len(), |line| line + 1) as u64;
            if line.is_some() || position == range.end {
                break;
            }
            if stretch.is_empty() {
                // The message is shorter than its row says.
                return Ok(found);
            }
        }
        if let Some(field) = current.and_then(|place: usize| found.get_mut(place)) {
            match field {
                Some(field) if is_continued => field.end = position,
                _ => *field = Some(start..position),
            }
        }
    }
    Ok(found)
}

/// What a line of a header starts.
enum Line {
    /// Nothing: it goes on with the one before.
    Continued,
    /// The end of the header.
    Empty,
    /// The field of this name. A line that is no field has none.
    Field(Vec<u8>),
}

/// The longest name of a field: a line has 998 bytes (RFC 5322, section
/// 2.1.1).
const FIELD_NAME_MAX_BYTES: usize = 998;

fn line_at<S: Stretches + ?Sized>(bytes: &mut S, start: u64, end: u64) -> Result<Line, S::Error> {
    let mut name = Vec::new();
    let mut position = start;
    while position < end && name.len() <= FIELD_NAME_MAX_BYTES {
        let Some(&byte) = bytes.at(position)?.first() else {
            break;
        };
        match byte {
            b' ' | b'\t' if position == start => return Ok(Line::Continued),
            b':' => {
                name.truncate(name.trim_ascii_end().len());
                return Ok(Line::Field(name));
            }
            b'\n' if name.is_empty() || name == b"\r" => return Ok(Line::Empty),
            b'\n' => break,
            _ => name.push(byte),
        }
        position += 1;
    }
    Ok(Line::Field(Vec::new()))
}
