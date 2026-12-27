//! The bytes of the parts, and what may be decoded to give them.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::ops::Range;

use mail_parser::Encoding;
use tabellarius_types::limits::{MIME_DECODED_SIZE_FACTOR, MIME_TEXT_MAX_BYTES};

use crate::charset;
use crate::file::FileReader;
use crate::html::abridged::Abridged;
use crate::kept::{self, Stops};
use crate::message::{Message, Part, Source, TransferEncoding};
use crate::transfer::Decoding;

/// The decoded bytes between two questions whether to go on.
const PIECE_BYTES: usize = 16 * 1024;

/// The bytes that may still be decoded for one message.
#[derive(Debug)]
pub(crate) struct Budget {
    left: usize,
    spent: usize,
}

impl Budget {
    pub(crate) fn of_size(size: usize) -> Self {
        Self {
            left: size.saturating_mul(MIME_DECODED_SIZE_FACTOR),
            spent: 0,
        }
    }

    pub(crate) fn spent(&self) -> usize {
        self.spent
    }

    /// Decodes `raw` and charges the length of the result. `None` when the
    /// budget does not cover it; nothing is charged then. A body that is not
    /// encoded costs nothing.
    pub(crate) fn decode<'x>(
        &mut self,
        encoding: &TransferEncoding,
        raw: &'x [u8],
    ) -> Option<Cow<'x, [u8]>> {
        let decoder = encoding.decoder();
        let most = match decoder {
            Encoding::None => return Some(Cow::Borrowed(raw)),
            Encoding::QuotedPrintable => raw.len(),
            Encoding::Base64 => 3 * raw.len().div_ceil(4),
        };
        // The body is only measured when its length leaves a doubt: once the
        // budget is spent, refusing it reads none of it.
        if most > self.left && (self.left == 0 || decoder.decoded_len(raw) > self.left) {
            return None;
        }
        let decoded = decoder.decode(raw);
        self.left = self.left.checked_sub(decoded.len())?;
        self.spent += decoded.len();
        Some(decoded)
    }

    /// The same bytes, decoded by pieces. `None` once `go_on` says to stop, before one of
    /// them.
    fn decode_while(
        &mut self,
        encoding: &TransferEncoding,
        raw: &[u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Vec<u8>>, BodyError> {
        let most = match encoding.decoder() {
            Encoding::Base64 => 3 * raw.len().div_ceil(4),
            Encoding::None | Encoding::QuotedPrintable => raw.len(),
        };
        let mut decoding = Decoding::of(encoding, 0..raw.len() as u64);
        let mut decoded = Vec::with_capacity(most.min(self.left));
        loop {
            if !go_on() {
                return Ok(None);
            }
            // One byte more tells that there is too much of it.
            let room = (self.left - decoded.len()).saturating_add(1);
            let Ok(read) = decoding.decode(&mut { raw }, room.min(PIECE_BYTES), &mut decoded);
            if read == 0 {
                break;
            }
            if decoded.len() > self.left {
                return Err(BodyError::OverBudget);
            }
        }
        self.left -= decoded.len();
        self.spent += decoded.len();
        Ok(Some(decoded))
    }
}

impl TransferEncoding {
    /// The encoding a raw header value names, read as the parser reads it.
    pub(crate) fn of(value: &[u8], stops: &mut Stops) -> Self {
        let token = value
            .split(|&byte| byte == b'(')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        let known: [(&[u8], Self); 6] = [
            (b"", Self::SevenBit),
            (b"7bit", Self::SevenBit),
            (b"8bit", Self::EightBit),
            (b"binary", Self::Binary),
            (b"quoted-printable", Self::QuotedPrintable),
            (b"base64", Self::Base64),
        ];
        known
            .into_iter()
            .find(|(name, _)| token.eq_ignore_ascii_case(name))
            .map_or_else(
                || {
                    // One byte past the limit is enough to cut the text.
                    let start = token.get(..=MIME_TEXT_MAX_BYTES).unwrap_or(token);
                    Self::Other(kept::text(&String::from_utf8_lossy(start), stops))
                },
                |(_, encoding)| encoding,
            )
    }

    pub(crate) fn decoder(&self) -> Encoding {
        match self {
            Self::SevenBit | Self::EightBit | Self::Binary | Self::Other(_) => Encoding::None,
            Self::QuotedPrintable => Encoding::QuotedPrintable,
            Self::Base64 => Encoding::Base64,
        }
    }
}

/// Reads the bodies of the parts of a message, without parsing it again.
///
/// Every byte it decodes counts against one budget of
/// [`MIME_DECODED_SIZE_FACTOR`] times the size of the message, so walking
/// the leaves of any message costs no more than its size. A message in
/// base64 that holds other parts is decoded once and kept; the body of a
/// leaf is decoded each time it is asked for.
///
/// ```
/// use tabellarius_mime::{Bodies, read};
///
/// let mail = b"Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8=\r\n";
/// let message = read(mail);
/// let mut bodies = Bodies::new(&message, mail);
/// assert_eq!(bodies.raw(0)?, b"SGVsbG8=\r\n");
/// assert_eq!(bodies.decoded(0)?.as_ref(), b"Hello");
/// # Ok::<(), tabellarius_mime::BodyError>(())
/// ```
#[derive(Debug)]
pub struct Bodies<'x> {
    message: &'x Message,
    bytes: &'x [u8],
    /// The decoded bodies of the parts others are read from.
    opened: BTreeMap<usize, Vec<u8>>,
    budget: Budget,
}

impl<'x> Bodies<'x> {
    /// The bodies of `message`, which [`read`](crate::read()) gave for these
    /// `bytes`.
    pub fn new(message: &'x Message, bytes: &'x [u8]) -> Self {
        Self {
            message,
            bytes,
            opened: BTreeMap::new(),
            budget: Budget::of_size(bytes.len()),
        }
    }

    /// The header fields of the part at this place in [`Message::parts`],
    /// as written.
    ///
    /// # Errors
    ///
    /// Those of [`Bodies::raw`].
    pub fn header(&mut self, part: usize) -> Result<&[u8], BodyError> {
        let part = self.part(part)?;
        self.range(part.source, &part.header)
    }

    /// The body of the part at this place in [`Message::parts`], as
    /// transferred.
    ///
    /// # Errors
    ///
    /// [`BodyError::NoSuchPart`] when the message has no such part, or is
    /// not the one these bytes gave. [`BodyError::OverBudget`] when the part
    /// is in an encoded message the budget does not let decode.
    pub fn raw(&mut self, part: usize) -> Result<&[u8], BodyError> {
        let part = self.part(part)?;
        self.range(part.source, &part.body)
    }

    /// The body of the part at this place in [`Message::parts`], without its
    /// transfer encoding. What is not valid in that encoding is skipped or
    /// kept as written.
    ///
    /// # Errors
    ///
    /// Those of [`Bodies::raw`], and [`BodyError::OverBudget`] when the
    /// budget does not cover the body itself.
    pub fn decoded(&mut self, part: usize) -> Result<Cow<'_, [u8]>, BodyError> {
        let part = self.part(part)?;
        self.open(part.source)?;
        let raw = in_source(self.bytes, &self.opened, part.source)
            .and_then(|source| source.get(part.body.clone()))
            .ok_or(BodyError::NoSuchPart)?;
        self.budget
            .decode(&part.encoding, raw)
            .ok_or(BodyError::OverBudget)
    }

    /// The text of the part at this place in [`Message::parts`], in the charset
    /// it names, as the crate reads any text.
    ///
    /// ```
    /// use tabellarius_mime::{Bodies, read};
    ///
    /// let mail = b"Content-Type: text/html; charset=latin1\n\n<p>\xe9t\xe9";
    /// let message = read(mail);
    /// assert_eq!(Bodies::new(&message, mail).text(0)?, "<p>\u{e9}t\u{e9}");
    /// # Ok::<(), tabellarius_mime::BodyError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`Bodies::decoded`].
    pub fn text(&mut self, part: usize) -> Result<String, BodyError> {
        let charset = self.part(part)?.charset.as_deref();
        let decoded = self.decoded(part)?;
        Ok(charset::body(charset, &decoded, false).into_owned())
    }

    /// The start of that text: what the first `most` bytes of the body give, as
    /// transferred, and whether there are more.
    ///
    /// # Errors
    ///
    /// Those of [`Bodies::decoded`].
    pub fn start_of_text(&mut self, part: usize, most: usize) -> Result<(String, bool), BodyError> {
        let part = self.part(part)?;
        self.open(part.source)?;
        let body = in_source(self.bytes, &self.opened, part.source)
            .and_then(|source| source.get(part.body.clone()))
            .ok_or(BodyError::NoSuchPart)?;
        let start = &body[..body.len().min(most)];
        let is_cut = start.len() < body.len();
        let decoded = self.budget.decode(&part.encoding, start);
        let decoded = decoded.ok_or(BodyError::OverBudget)?;
        let text = charset::body(part.charset.as_deref(), &decoded, is_cut);
        Ok((text.into_owned(), is_cut))
    }

    /// The start of that text, that of a page: its first `most` bytes once its
    /// transfer encoding is decoded and once the comments are left out, what the
    /// scripts have beyond a few kilobytes, and of a longer body what its style
    /// sheets have beyond half of `most`. It looks for them in the first `passed`
    /// bytes. The page is read the same but for these.
    ///
    /// `None` once `go_on`, which is asked every few kilobytes, answers that nobody
    /// waits for it.
    ///
    /// ```
    /// use tabellarius_mime::{Bodies, read};
    ///
    /// let mail = b"Content-Type: text/html\n\n<p><!-- nobody sees this -->See</p>";
    /// let message = read(mail);
    /// let mut bodies = Bodies::new(&message, mail);
    /// let start = bodies.start_of_page(0, 13, 1_000, &mut || true)?.expect("nothing stops it");
    /// assert_eq!((&*start.text, start.kept, start.is_cut), ("<p><!>See</p>", 13, false));
    /// # Ok::<(), tabellarius_mime::BodyError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`Bodies::raw`].
    pub fn start_of_page(
        &mut self,
        part: usize,
        most: usize,
        passed: usize,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<Option<PageStart>, BodyError> {
        if self.open_while(part, go_on).is_none() {
            return Ok(None);
        }
        let part = self.part(part)?;
        self.open(part.source)?;
        let mut body = in_source(self.bytes, &self.opened, part.source)
            .and_then(|source| source.get(part.body.clone()))
            .ok_or(BodyError::NoSuchPart)?;
        let charset = part.charset.as_deref();
        let is_read = charset::is_ascii_kept(charset);
        let mut decoding = Decoding::of(&part.encoding, 0..body.len() as u64);
        let mut start = Abridged::new(if body.len() > most { most / 2 } else { most });
        start.kept.reserve(body.len().min(most) + PIECE_BYTES);
        let mut piece = Vec::with_capacity(PIECE_BYTES);
        let (mut taken, mut is_cut) = (0, false);
        loop {
            if !go_on() {
                return Ok(None);
            }
            piece.clear();
            let Ok(read) = decoding.decode(&mut body, PIECE_BYTES, &mut piece);
            if read == 0 {
                break;
            }
            if taken >= passed || start.kept.len() >= most {
                is_cut = true;
                break;
            }
            taken += read;
            if is_read {
                start.add(&piece);
            } else {
                start.kept.extend_from_slice(&piece);
            }
        }
        is_cut |= start.kept.len() > most;
        start.kept.truncate(most);
        Ok(Some(PageStart {
            text: charset::body(charset, &start.kept, is_cut).into_owned(),
            kept: start.kept.len(),
            passed: taken,
            is_cut: is_cut || start.is_sheet_cut || start.is_script_cut,
            is_sheet_cut: start.is_sheet_cut,
        }))
    }

    /// The same bytes as [`Bodies::decoded`], to read by pieces and from any
    /// place: a long file is never held whole. `goes_on` is asked at every few
    /// kilobytes whether to go on, also while the encoded messages the file is in are
    /// decoded.
    ///
    /// # Errors
    ///
    /// Those of [`Bodies::raw`], and [`BodyError::Stopped`] when `goes_on` says to stop
    /// before the file is there.
    pub fn file<'a>(
        &'a mut self,
        part: usize,
        goes_on: &'a dyn Fn() -> bool,
    ) -> Result<FileReader<'a>, BodyError> {
        let part = self.part(part)?;
        if !self.open_asking(part.source, &mut || goes_on())? {
            return Err(BodyError::Stopped);
        }
        let raw = self.range(part.source, &part.body)?;
        Ok(FileReader::new(raw, &part.encoding, goes_on))
    }

    /// Decodes the encoded messages the part at this place in [`Message::parts`] is in,
    /// which the other calls do at once and may take long for. What cannot be decoded
    /// is an error of theirs.
    ///
    /// `None` once `go_on`, which is asked every few kilobytes, answers that nobody
    /// waits for it.
    ///
    /// ```
    /// use tabellarius_mime::{Bodies, read};
    ///
    /// // `Subject: x`, two ends of lines and `Hello`.
    /// let mail = b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\nU3ViamVjdDogeAoKSGVsbG8=";
    /// let message = read(mail);
    /// let mut bodies = Bodies::new(&message, mail);
    /// assert_eq!(bodies.open_while(1, &mut || false), None);
    /// assert_eq!(bodies.open_while(1, &mut || true), Some(()));
    /// assert_eq!(bodies.raw(1)?, b"Hello");
    /// # Ok::<(), tabellarius_mime::BodyError>(())
    /// ```
    pub fn open_while(&mut self, part: usize, go_on: &mut dyn FnMut() -> bool) -> Option<()> {
        let source = self.message.parts.get(part).map(|part| part.source);
        match source.map(|source| self.open_asking(source, go_on)) {
            Some(Ok(false)) => None,
            _ => Some(()),
        }
    }

    fn part(&self, part: usize) -> Result<&'x Part, BodyError> {
        self.message.parts.get(part).ok_or(BodyError::NoSuchPart)
    }

    fn range(&mut self, source: Source, range: &Range<usize>) -> Result<&[u8], BodyError> {
        self.open(source)?;
        in_source(self.bytes, &self.opened, source)
            .and_then(|source| source.get(range.clone()))
            .ok_or(BodyError::NoSuchPart)
    }

    fn open(&mut self, source: Source) -> Result<(), BodyError> {
        self.open_asking(source, &mut || true).map(|_| ())
    }

    /// Decodes what `source` is made of, from the outside in. Says whether `go_on` let it
    /// do so.
    fn open_asking(
        &mut self,
        mut source: Source,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<bool, BodyError> {
        let mut closed = Vec::new();
        while let Source::DecodedBody(holder) = source {
            if self.opened.contains_key(&holder) {
                break;
            }
            // A part comes after the one that holds it: anything else is a
            // message this crate did not give, and could go round in circles.
            if closed.last().is_some_and(|&inner| holder >= inner) {
                return Err(BodyError::NoSuchPart);
            }
            closed.push(holder);
            source = self.part(holder)?.source;
        }
        while let Some(holder) = closed.pop() {
            let part = self.part(holder)?;
            let raw = in_source(self.bytes, &self.opened, part.source)
                .and_then(|source| source.get(part.body.clone()))
                .ok_or(BodyError::NoSuchPart)?;
            let decoded = self.budget.decode_while(&part.encoding, raw, go_on)?;
            let Some(decoded) = decoded else {
                return Ok(false);
            };
            self.opened.insert(holder, decoded);
        }
        Ok(true)
    }
}

fn in_source<'a>(
    bytes: &'a [u8],
    opened: &'a BTreeMap<usize, Vec<u8>>,
    source: Source,
) -> Option<&'a [u8]> {
    match source {
        Source::Message => Some(bytes),
        Source::DecodedBody(holder) => opened.get(&holder).map(Vec::as_slice),
    }
}

/// The start of a page: see [`Bodies::start_of_page`].
#[derive(Clone, PartialEq, Eq)]
pub struct PageStart {
    /// Its text.
    pub text: String,
    /// The bytes that text is made of.
    pub kept: usize,
    /// Those that were looked at.
    pub passed: usize,
    /// Whether there is more, or was more in a style sheet or a script.
    pub is_cut: bool,
    /// Whether it was in a style sheet: nobody knows which texts the rest hides.
    pub is_sheet_cut: bool,
}

/// Shows nothing of the text.
impl fmt::Debug for PageStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageStart")
            .field("kept", &self.kept)
            .field("passed", &self.passed)
            .field("is_cut", &self.is_cut)
            .field("is_sheet_cut", &self.is_sheet_cut)
            .finish_non_exhaustive()
    }
}

/// Why the body of a part is not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    /// The message has no part at this place, or the bytes are not those the
    /// message was read from.
    NoSuchPart,
    /// Decoding it would pass the budget of the message.
    OverBudget,
    /// Nobody waits for it any more.
    Stopped,
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoSuchPart => "the message has no such part",
            Self::OverBudget => "the message decodes to more than its size allows",
            Self::Stopped => "nobody waits for the body",
        })
    }
}

impl Error for BodyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_encoding_is_read_as_the_parser_reads_it() {
        for (value, encoding) in [
            ("", TransferEncoding::SevenBit),
            (" 7bit\r\n", TransferEncoding::SevenBit),
            (" 8BIT\r\n", TransferEncoding::EightBit),
            (" binary\r\n", TransferEncoding::Binary),
            (" Quoted-Printable\r\n", TransferEncoding::QuotedPrintable),
            (" base64 (a comment)\r\n", TransferEncoding::Base64),
            (
                " base64;\r\n",
                TransferEncoding::Other("base64;".to_owned()),
            ),
            (
                " x-uuencode\r\n",
                TransferEncoding::Other("x-uuencode".to_owned()),
            ),
        ] {
            let read = TransferEncoding::of(value.as_bytes(), &mut Stops::default());
            assert_eq!(read, encoding, "{value:?}");
            let mail = format!("Content-Transfer-Encoding:{value}\n\n");
            let parsed = mail_parser::MessageParser::new()
                .parse(&mail)
                .expect("a message");
            assert_eq!(
                parsed.root().root_part().encoding(),
                encoding.decoder(),
                "{value:?}"
            );
        }
    }

    #[test]
    fn what_is_decoded_by_pieces_is_counted_and_refused_the_same() {
        let long = "QUJD".repeat(PIECE_BYTES);
        for (encoding, raw) in [
            (TransferEncoding::Base64, long.as_str()),
            (TransferEncoding::Base64, "QUJ\r\nD=="),
            (TransferEncoding::QuotedPrintable, "=41 b=\r\n  \r\n"),
            (TransferEncoding::QuotedPrintable, ""),
        ] {
            let whole = encoding.decoder().decode(raw.as_bytes()).into_owned();
            for left in [0, whole.len().saturating_sub(1), whole.len(), usize::MAX] {
                let budget = || Budget { left, spent: 0 };
                let (mut at_once, mut by_pieces) = (budget(), budget());
                let expected = at_once.decode(&encoding, raw.as_bytes());
                let mut asked = 0;
                let found = by_pieces.decode_while(&encoding, raw.as_bytes(), &mut || {
                    asked += 1;
                    true
                });
                let found = found.ok().flatten();
                assert_eq!(found.as_deref(), expected.as_deref(), "{raw:.9} {left}");
                let counts = |budget: &Budget| (budget.left, budget.spent);
                assert_eq!(counts(&by_pieces), counts(&at_once), "{raw:.9} {left}");
                if found.is_some() {
                    assert!(asked > whole.len() / PIECE_BYTES, "{raw:.9}");
                }
            }
        }
    }

    /// A file asks for itself, whoever forgot to open what it is in.
    #[test]
    fn a_file_in_an_encoded_message_can_be_stopped_while_that_is_decoded() {
        let head = "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n";
        // `Subject: x`, two ends of lines, and many times `ABC`.
        let mail = format!("{head}U3ViamVjdDogeAoK{}", "QUJD".repeat(4 * PIECE_BYTES));
        let message = crate::read(mail.as_bytes());
        let asked = std::cell::Cell::new(0);
        let goes_on = || {
            asked.set(asked.get() + 1);
            asked.get() < 3
        };
        let mut bodies = Bodies::new(&message, mail.as_bytes());
        assert_eq!(bodies.file(1, &goes_on).err(), Some(BodyError::Stopped));
        assert_eq!(asked.get(), 3);
        assert!(bodies.file(1, &|| true).is_ok());
    }

    #[test]
    fn a_body_past_the_budget_is_refused_and_costs_nothing() {
        let mut budget = Budget::of_size(2);
        let left = 2 * MIME_DECODED_SIZE_FACTOR;
        let raw = "=41".repeat(left + 1);
        let encoding = TransferEncoding::QuotedPrintable;
        assert_eq!(budget.decode(&encoding, raw.as_bytes()), None);
        assert_eq!(budget.spent(), 0);
        let fits = "=41".repeat(left);
        assert_eq!(
            budget.decode(&encoding, fits.as_bytes()).as_deref(),
            Some("A".repeat(left).as_bytes())
        );
        assert_eq!(budget.spent(), left);
        assert_eq!(budget.decode(&encoding, b"=41"), None);
        // A body that is not encoded is not decoded.
        let text = budget.decode(&TransferEncoding::SevenBit, b"text");
        assert_eq!(text.as_deref(), Some(&b"text"[..]));
        assert_eq!(budget.spent(), left);
    }

    #[test]
    fn parts_that_hold_each_other_are_refused() {
        let mail = b"a: b\n\ntext";
        let mut message = crate::read(mail);
        message.parts[0].source = Source::DecodedBody(0);
        assert_eq!(
            Bodies::new(&message, mail).raw(0),
            Err(BodyError::NoSuchPart)
        );
    }
}
