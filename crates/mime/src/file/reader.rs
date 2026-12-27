//! A file of a message, read by pieces.

use std::fmt;

use super::Unread;
use crate::message::TransferEncoding;
use crate::transfer::{Decoding, Stretches};

/// The decoded bytes held at once.
pub(crate) const PIECE: usize = 64 * 1024;

/// How many times the bytes of a file may be read again, in multiples of its
/// size: whoever wrote it says where its directory leads.
const READINGS: u64 = 6;

/// The file one part of a message holds, without its transfer encoding, read
/// from any place without being held: of one in base64 or in quoted-printable,
/// 64 KiB are there at once, with the place of each piece in the
/// message. [`Bodies::file`](crate::Bodies::file) gives it.
///
/// The bytes are those of [`Bodies::decoded`](crate::Bodies::decoded). They
/// cost no budget of the message: what is read again and again is counted here,
/// and past a few times the size of the file it is not read any more.
///
/// ```
/// use tabellarius_mime::{Bodies, read};
///
/// let mail = b"Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8=\r\n";
/// let message = read(mail);
/// let mut bodies = Bodies::new(&message, mail);
/// let mut file = bodies.file(0, &|| true)?;
/// let mut whole = Vec::new();
/// file.each_piece(|piece| whole.extend_from_slice(piece))?;
/// assert_eq!(whole, b"Hello");
/// assert_eq!(file.at(4)?, b"o");
/// assert_eq!(file.size()?, 5);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FileReader<'x> {
    raw: &'x [u8],
    goes_on: &'x dyn Fn() -> bool,
    is_plain: bool,
    /// Where each piece starts, as far as they are known.
    starts: Vec<Decoding>,
    /// The piece that is held, and which it is.
    held: Vec<u8>,
    number: Option<usize>,
    size: Option<u64>,
    /// The bytes of the message that may still be read.
    left: u64,
}

/// Shows none of its bytes.
impl fmt::Debug for FileReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileReader")
            .field("raw", &self.raw.len())
            .finish_non_exhaustive()
    }
}

/// The bytes of the message, which are not given any more once the reading has
/// to stop.
struct Stoppable<'x> {
    raw: &'x [u8],
    goes_on: &'x dyn Fn() -> bool,
}

impl Stretches for Stoppable<'_> {
    type Error = Unread;

    fn at(&mut self, position: u64) -> Result<&[u8], Unread> {
        if !(self.goes_on)() {
            return Err(Unread::Stopped);
        }
        Ok(from(self.raw, position))
    }
}

/// At most 64 KiB of `raw` from `position` on.
fn from(raw: &[u8], position: u64) -> &[u8] {
    let start = usize::try_from(position).unwrap_or(usize::MAX);
    let rest = raw.get(start..).unwrap_or_default();
    &rest[..rest.len().min(PIECE)]
}

impl<'x> FileReader<'x> {
    /// The file in `raw`. `goes_on` is asked again and again whether to go on.
    pub(crate) fn new(
        raw: &'x [u8],
        encoding: &TransferEncoding,
        goes_on: &'x dyn Fn() -> bool,
    ) -> Self {
        let length = raw.len() as u64;
        let name = match encoding {
            TransferEncoding::Base64 => Some("base64"),
            TransferEncoding::QuotedPrintable => Some("quoted-printable"),
            _ => None,
        };
        let decoding = name.and_then(|name| Decoding::new(name, 0..length));
        Self {
            raw,
            goes_on,
            is_plain: decoding.is_none(),
            starts: decoding.into_iter().collect(),
            held: Vec::new(),
            number: None,
            size: decoding.is_none().then_some(length),
            left: length.saturating_mul(READINGS) + PIECE as u64,
        }
    }

    /// A file that this one holds as it is in `raw`, read until this one has to
    /// stop.
    pub(crate) fn beside<'y>(&self, raw: &'y [u8]) -> FileReader<'y>
    where
        'x: 'y,
    {
        FileReader::new(raw, &TransferEncoding::Binary, self.goes_on)
    }

    /// What says whether to go on.
    pub(super) fn budget(&self) -> &'x dyn Fn() -> bool {
        self.goes_on
    }

    /// A file that is not encoded.
    #[cfg(test)]
    pub(crate) fn plain(raw: &'x [u8]) -> Self {
        Self::new(raw, &TransferEncoding::Binary, &|| true)
    }

    /// The bytes from `position` on, as many as are at hand, 64 KiB at most:
    /// none at the end or past it alone.
    ///
    /// # Errors
    ///
    /// [`Unread::Stopped`] when the reading was told to stop, and
    /// [`Unread::TooLong`] when it cost all it may.
    pub fn at(&mut self, position: u64) -> Result<&[u8], Unread> {
        // Whatever is held already: who reads it again and again works too.
        if !(self.goes_on)() {
            return Err(Unread::Stopped);
        }
        if self.is_plain {
            return Ok(from(self.raw, position));
        }
        let number = usize::try_from(position / PIECE as u64).unwrap_or(usize::MAX);
        if self.number != Some(number) {
            // The pieces before it say where it starts.
            while self.starts.len() <= number {
                if self.size.is_some() {
                    return Ok(&[]);
                }
                self.hold(self.starts.len() - 1)?;
            }
            if self.number != Some(number) {
                self.hold(number)?;
            }
        }
        let start = (position % PIECE as u64) as usize;
        Ok(self.held.get(start..).unwrap_or_default())
    }

    /// Decodes the piece `number`, whose start is known.
    fn hold(&mut self, number: usize) -> Result<(), Unread> {
        if self.left == 0 {
            return Err(Unread::TooLong);
        }
        let mut decoding = self.starts[number];
        let before = decoding.position();
        self.number = None;
        self.held.clear();
        let mut bytes = Stoppable {
            raw: self.raw,
            goes_on: self.goes_on,
        };
        decoding.decode(&mut bytes, PIECE, &mut self.held)?;
        self.number = Some(number);
        self.left = self.left.saturating_sub(decoding.position() - before);
        if self.held.len() < PIECE {
            self.size = Some((number * PIECE + self.held.len()) as u64);
        } else if self.starts.len() == number + 1 {
            self.starts.push(decoding);
        }
        Ok(())
    }

    /// How many bytes the file has.
    ///
    /// # Errors
    ///
    /// Those of [`FileReader::at`].
    pub fn size(&mut self) -> Result<u64, Unread> {
        loop {
            if let Some(size) = self.size {
                return Ok(size);
            }
            self.hold(self.starts.len() - 1)?;
        }
    }

    /// Gives `take` all the bytes, a piece after the other.
    ///
    /// # Errors
    ///
    /// Those of [`FileReader::at`].
    pub fn each_piece(&mut self, mut take: impl FnMut(&[u8])) -> Result<(), Unread> {
        let mut position = 0;
        loop {
            let piece = self.at(position)?;
            if piece.is_empty() {
                return Ok(());
            }
            take(piece);
            position += piece.len() as u64;
        }
    }

    /// The `length` bytes from `position` on, or as many as there are.
    pub(crate) fn bytes(&mut self, position: u64, length: usize) -> Result<Vec<u8>, Unread> {
        let mut bytes = Vec::with_capacity(length.min(PIECE));
        while bytes.len() < length {
            let piece = self.at(position.saturating_add(bytes.len() as u64))?;
            if piece.is_empty() {
                break;
            }
            bytes.extend_from_slice(&piece[..piece.len().min(length - bytes.len())]);
        }
        Ok(bytes)
    }

    /// The `N` bytes from `position` on, when there are as many.
    pub(crate) fn array<const N: usize>(
        &mut self,
        position: u64,
    ) -> Result<Option<[u8; N]>, Unread> {
        if let Some(bytes) = self.at(position)?.first_chunk() {
            return Ok(Some(*bytes));
        }
        Ok(self.bytes(position, N)?.first_chunk().copied())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::choice::Choice;
    use crate::{Bodies, read};

    fn encoded(encoding: &str, body: &[u8]) -> Vec<u8> {
        let head = format!("Content-Transfer-Encoding: {encoding}\n\n");
        [head.as_bytes(), body].concat()
    }

    /// Bodies longer than a piece, with what decoders stumble on.
    #[test]
    fn a_file_read_from_any_place_is_the_decoded_body() {
        let mut choice = Choice(0x48);
        let pieces: [&[u8]; 12] = [
            b"QUJD",
            b"R0VG",
            b"=",
            b"==",
            b"\r\n",
            b"!",
            b"=41",
            b"= \r\n",
            b"  ",
            b"=\n",
            b"x",
            b"SGVsbG8gd29ybGQgSGVsbG8gd29ybGQgSGVsbG8gd29ybGQgSGVsbG8gd29ybGQh",
        ];
        for encoding in ["base64", "quoted-printable", "8bit", "x-other"] {
            for _ in 0..4 {
                let mut body = Vec::new();
                while body.len() < 3 * PIECE {
                    body.extend(choice.row(&pieces, 40));
                }
                let mail = encoded(encoding, &body);
                let message = read(&mail);
                let mut bodies = Bodies::new(&message, &mail);
                let decoded = bodies.decoded(0).expect("a body").into_owned();
                let mut file = bodies.file(0, &|| true).expect("a file");
                let mut whole = Vec::new();
                file.each_piece(|piece| whole.extend_from_slice(piece))
                    .expect("read");
                assert!(whole == decoded, "{encoding}");
                assert_eq!(file.size(), Ok(decoded.len() as u64));
                for _ in 0..10 {
                    let at = choice.below(decoded.len() + 10);
                    let length = choice.below(PIECE + 100);
                    let end = (at + length).min(decoded.len());
                    let expected = decoded.get(at..end).unwrap_or_default();
                    let mut file = bodies.file(0, &|| true).expect("a file");
                    let bytes = file.bytes(at as u64, length).expect("read");
                    assert!(bytes == expected, "{encoding} {at} {length}");
                }
            }
        }
    }

    #[test]
    fn a_file_as_long_as_its_pieces_has_an_end() {
        for size in [0, 1, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE] {
            let body = "=41".repeat(size);
            let encoding = TransferEncoding::QuotedPrintable;
            let mut file = FileReader::new(body.as_bytes(), &encoding, &|| true);
            assert_eq!(file.at(size as u64), Ok(&[][..]));
            assert_eq!(file.at(u64::MAX), Ok(&[][..]));
            assert_eq!(file.size(), Ok(size as u64));
        }
    }

    #[test]
    fn a_reading_that_goes_back_without_end_is_ended() {
        let body = "QUJD".repeat(PIECE);
        let mut file = FileReader::new(body.as_bytes(), &TransferEncoding::Base64, &|| true);
        let end = file.size().expect("a size") - 1;
        let turns = (0..1_000).take_while(|_| file.at(0).is_ok() && file.at(end).is_ok());
        let turns = turns.count();
        assert!((1..100).contains(&turns), "{turns}");
        let is_over = |read: Result<&[u8], Unread>| read == Err(Unread::TooLong);
        assert!(is_over(file.at(end)) || is_over(file.at(0)));
    }

    /// Also when all of it is held already.
    #[test]
    fn a_piece_that_is_held_is_not_given_once_it_has_to_stop() {
        let is_over = Cell::new(false);
        let goes_on = || !is_over.get();
        for encoding in [TransferEncoding::Base64, TransferEncoding::Binary] {
            is_over.set(false);
            let mut file = FileReader::new(b"QUJD", &encoding, &goes_on);
            assert!(!file.at(0).expect("read").is_empty());
            is_over.set(true);
            assert_eq!(file.at(0), Err(Unread::Stopped));
        }
    }

    /// Also within one piece: what is no digit is passed over without end.
    #[test]
    fn a_reading_stops_when_it_is_told() {
        let body = "!".repeat(100 * PIECE);
        for encoding in [TransferEncoding::Base64, TransferEncoding::Binary] {
            let asked = Cell::new(0);
            let goes_on = || {
                asked.set(asked.get() + 1);
                asked.get() < 5
            };
            let mut file = FileReader::new(body.as_bytes(), &encoding, &goes_on);
            assert_eq!(file.each_piece(|_| ()), Err(Unread::Stopped));
            assert_eq!(asked.get(), 5);
        }
    }
}
