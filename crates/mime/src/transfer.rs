//! Decodes a body a piece at a time, for whoever gives it to a client that
//! takes its time: what is kept between two pieces is a few bytes, whatever
//! the body holds.
//!
//! The bytes are those [`Bodies::decoded`](crate::Bodies::decoded) gives,
//! which the tests hold both to on random bodies cut anywhere.

use std::ops::Range;

use crate::message::TransferEncoding;

/// Bytes that are read from any place, a stretch at a time.
pub trait Stretches {
    /// Why they cannot be read.
    type Error;

    /// Those from `position` on, as many as are at hand: none at the end or
    /// past it alone.
    fn at(&mut self, position: u64) -> Result<&[u8], Self::Error>;
}

/// Bytes in memory.
impl Stretches for &[u8] {
    type Error = std::convert::Infallible;

    fn at(&mut self, position: u64) -> Result<&[u8], Self::Error> {
        let start = usize::try_from(position).unwrap_or(usize::MAX);
        Ok(self.get(start..).unwrap_or_default())
    }
}

/// A body being decoded, up to a place in it. A copy goes on from the same
/// place. So does this one after its bytes could not be read, and what it gave
/// before that counts: whoever reads a long body may stop it with an error and
/// go on later, however far it had to look ahead.
///
/// ```
/// use tabellarius_mime::Decoding;
///
/// let mail: &[u8] = b"Hello =\r\nWorld=21  \r\n";
/// let mut decoding = Decoding::new("quoted-printable", 0..23).expect("a known encoding");
/// let mut text = Vec::new();
/// // No more than four bytes at a time.
/// while decoding.decode(&mut { mail }, 4, &mut text)? > 0 {}
/// assert_eq!(text, b"Hello World!\r\n");
/// assert!(Decoding::new("x-uuencode", 0..23).is_none());
/// # Ok::<(), std::convert::Infallible>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoding {
    position: u64,
    end: u64,
    encoding: Encoding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    /// The bytes are those of the body.
    Identity,
    Base64 {
        /// The bits read and not given yet, fewer than eight.
        bits: u32,
        count: u8,
    },
    QuotedPrintable {
        /// The next byte is given as it is: it follows a `=` that escapes
        /// nothing.
        is_literal: bool,
        blanks: Blanks,
        /// How far the blanks after the last `=` were looked at.
        escaped: u64,
    },
}

/// The blanks that were last looked at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Blanks {
    /// Where they end, as far as they were looked at.
    end: u64,
    /// Whether they are text, once that is known: those before the end of a
    /// line are not.
    are_text: Option<bool>,
}

impl Decoding {
    /// The body that is in `range`, in the transfer encoding `name`. Nothing
    /// when nobody knows it.
    pub fn new(name: &str, range: Range<u64>) -> Option<Self> {
        let encoding = match name.to_ascii_lowercase().as_str() {
            "7bit" | "8bit" | "binary" => Encoding::Identity,
            "base64" => Encoding::Base64 { bits: 0, count: 0 },
            "quoted-printable" => Encoding::QuotedPrintable {
                is_literal: false,
                blanks: Blanks::default(),
                escaped: 0,
            },
            _ => return None,
        };
        Some(Self {
            position: range.start,
            end: range.end,
            encoding,
        })
    }

    /// The body of a part that says it is in `encoding`, in `range`. One nobody
    /// knows is given as it is.
    pub fn of(encoding: &TransferEncoding, range: Range<u64>) -> Self {
        let known = match encoding {
            TransferEncoding::QuotedPrintable => Self::new("quoted-printable", range.clone()),
            TransferEncoding::Base64 => Self::new("base64", range.clone()),
            TransferEncoding::SevenBit
            | TransferEncoding::EightBit
            | TransferEncoding::Binary
            | TransferEncoding::Other(_) => None,
        };
        known.unwrap_or_else(|| Self::raw(range))
    }

    /// The same bytes, not decoded.
    pub fn raw(range: Range<u64>) -> Self {
        Self {
            position: range.start,
            end: range.end,
            encoding: Encoding::Identity,
        }
    }

    /// Where what it decodes next starts.
    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    /// Goes past the next `count` bytes without reading them, when what is
    /// given is what is stored. Says how many are still to skip.
    pub fn skip_unread(&mut self, count: u64) -> u64 {
        if self.encoding != Encoding::Identity {
            return count;
        }
        let skipped = count.min(self.end.saturating_sub(self.position));
        self.position += skipped;
        count - skipped
    }

    /// Goes past `left` bytes, each of which is read, and has `left` say how
    /// many remain: some once the body is over.
    pub fn pass<S: Stretches + ?Sized>(
        &mut self,
        bytes: &mut S,
        left: &mut u64,
    ) -> Result<(), S::Error> {
        const PIECE_BYTES: usize = 4 * 1024;
        let mut piece = Vec::new();
        while *left > 0 && self.position < self.end {
            if self.encoding == Encoding::Identity {
                let there = bytes.at(self.position)?.len() as u64;
                let there = there.min(self.end - self.position);
                if there == 0 {
                    // The bytes end before the body does.
                    self.position = self.end;
                }
                self.position += there.min(*left);
                *left -= there.min(*left);
            } else {
                piece.clear();
                let most = usize::try_from(*left).unwrap_or(usize::MAX);
                let decoded = self.decode(bytes, most.min(PIECE_BYTES), &mut piece);
                *left -= piece.len() as u64;
                decoded?;
            }
        }
        Ok(())
    }

    /// Adds at most `most` bytes to `out`, and says how many: none once the
    /// body is over, or when `most` is none. Those added before an error are
    /// given.
    pub fn decode<S: Stretches + ?Sized>(
        &mut self,
        bytes: &mut S,
        most: usize,
        out: &mut Vec<u8>,
    ) -> Result<usize, S::Error> {
        let start = out.len();
        let full = start + most;
        while out.len() < full && self.position < self.end {
            let room = full - out.len();
            let left = usize::try_from(self.end - self.position).unwrap_or(usize::MAX);
            let stretch = bytes.at(self.position)?;
            let stretch = &stretch[..stretch.len().min(left)];
            if stretch.is_empty() {
                // The bytes end before the body does.
                self.position = self.end;
                break;
            }
            let read = match &mut self.encoding {
                Encoding::Identity => {
                    let taken = stretch.len().min(room);
                    out.extend_from_slice(&stretch[..taken]);
                    taken
                }
                Encoding::Base64 { bits, count } => base64(stretch, bits, count, room, out),
                Encoding::QuotedPrintable {
                    is_literal, blanks, ..
                } => {
                    let plain = stretch[..stretch.len().min(room)]
                        .iter()
                        .position(|byte| matches!(byte, b'=' | b'\r' | b' ' | b'\t'))
                        .unwrap_or(stretch.len().min(room));
                    if *is_literal {
                        *is_literal = false;
                        out.push(stretch[0]);
                        1
                    } else if plain > 0 {
                        out.extend_from_slice(&stretch[..plain]);
                        plain
                    } else if stretch[0] == b'=' {
                        self.escape(bytes, out)?;
                        continue;
                    } else if stretch[0] == b'\r' {
                        let next = byte_at(bytes, self.position + 1, self.end)?;
                        if next == Some(b'\n') {
                            out.push(b'\r');
                        }
                        1
                    } else {
                        if blanks.look(bytes, self.position, self.end)? {
                            out.push(byte_at(bytes, self.position, self.end)?.unwrap_or(b' '));
                            1
                        } else {
                            self.position = blanks.end;
                            0
                        }
                    }
                }
            };
            self.position += read as u64;
        }
        Ok(out.len() - start)
    }

    /// Goes past the `=` of quoted-printable at the position, and what it
    /// escapes.
    fn escape<S: Stretches + ?Sized>(
        &mut self,
        bytes: &mut S,
        out: &mut Vec<u8>,
    ) -> Result<(), S::Error> {
        let after = self.position + 1;
        let first = byte_at(bytes, after, self.end)?;
        let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
        if let Some(high) = digit(first)
            && let Some(low) = digit(byte_at(bytes, after + 1, self.end)?)
        {
            // Two digits make a byte.
            out.push((high * 16 + low) as u8);
            self.position = after + 2;
            return Ok(());
        }
        // The end of the line, which goes with it: blanks may stand between.
        let mut line_end = after;
        if let Encoding::QuotedPrintable { escaped, .. } = &mut self.encoding {
            // Further than that when it was stopped there.
            *escaped = after.max(*escaped);
            skip_blanks(bytes, escaped, self.end)?;
            line_end = *escaped;
        }
        let soft_break = match byte_at(bytes, line_end, self.end)? {
            None => Some(0),
            Some(b'\n') => Some(1),
            Some(b'\r') if byte_at(bytes, line_end + 1, self.end)? == Some(b'\n') => Some(2),
            Some(_) => None,
        };
        if let Some(length) = soft_break {
            self.position = line_end + length;
            return Ok(());
        }
        out.push(b'=');
        self.position = after;
        if first == Some(b'\r') {
            self.position += 1;
        } else if let Encoding::QuotedPrintable { is_literal, .. } = &mut self.encoding {
            *is_literal = true;
        }
        Ok(())
    }
}

/// Decodes what it may of `stretch` into at most `room` bytes, and says how
/// much of it that took. A byte that is no digit is passed over, and `=` ends
/// a group.
fn base64(stretch: &[u8], bits: &mut u32, count: &mut u8, room: usize, out: &mut Vec<u8>) -> usize {
    let full = out.len() + room;
    let mut read = 0;
    while let Some(&byte) = stretch.get(read) {
        if out.len() == full {
            break;
        }
        // Whole groups, as nearly all are.
        if *count == 0
            && out.len() + 3 <= full
            && let Some(&[a, b, c, d]) = stretch[read..].first_chunk()
        {
            let digits = [a, b, c, d].map(|byte| u32::from(DIGITS[usize::from(byte)]));
            if digits.iter().all(|digit| *digit < 64) {
                let group = digits.iter().fold(0, |group, digit| group << 6 | digit);
                out.extend_from_slice(&group.to_be_bytes()[1..]);
                read += 4;
                continue;
            }
        }
        read += 1;
        let digit = DIGITS[usize::from(byte)];
        if digit < 64 {
            *bits = *bits << 6 | u32::from(digit);
            *count += 6;
            if *count >= 8 {
                *count -= 8;
                out.push((*bits >> *count) as u8);
                *bits &= (1 << *count) - 1;
            }
            // Four digits are three bytes, and leave nothing.
        } else if byte == b'=' {
            (*bits, *count) = (0, 0);
        }
    }
    read
}

/// The value of each digit of base64, and 64 for what is none.
static DIGITS: [u8; 256] = {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut digits = [64; 256];
    let mut value = 0;
    while value < ALPHABET.len() {
        digits[ALPHABET[value] as usize] = value as u8;
        value += 1;
    }
    digits
};

fn byte_at<S: Stretches + ?Sized>(
    bytes: &mut S,
    position: u64,
    end: u64,
) -> Result<Option<u8>, S::Error> {
    if position >= end {
        return Ok(None);
    }
    Ok(bytes.at(position)?.first().copied())
}

/// Goes past the blanks at `position`.
fn skip_blanks<S: Stretches + ?Sized>(
    bytes: &mut S,
    position: &mut u64,
    end: u64,
) -> Result<(), S::Error> {
    while *position < end {
        let stretch = bytes.at(*position)?;
        let is_blank = |byte: &&u8| matches!(byte, b' ' | b'\t');
        let blanks = stretch.iter().take_while(is_blank).count();
        *position = end.min(*position + blanks as u64);
        if blanks < stretch.len() || stretch.is_empty() {
            break;
        }
    }
    Ok(())
}

impl Blanks {
    /// Whether the blanks at `position` are text, with the CRs alone among
    /// them. They are looked at once, from where that was stopped.
    fn look<S: Stretches + ?Sized>(
        &mut self,
        bytes: &mut S,
        position: u64,
        end: u64,
    ) -> Result<bool, S::Error> {
        if position >= self.end {
            *self = Self {
                end: position,
                are_text: None,
            };
        }
        loop {
            if let Some(are_text) = self.are_text {
                return Ok(are_text);
            }
            skip_blanks(bytes, &mut self.end, end)?;
            match byte_at(bytes, self.end, end)? {
                None | Some(b'\n') => self.are_text = Some(false),
                Some(b'\r') if byte_at(bytes, self.end + 1, end)? == Some(b'\n') => {
                    self.are_text = Some(false);
                }
                Some(b'\r') => self.end += 1,
                Some(_) => self.are_text = Some(true),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::Choice;

    /// Bytes that come a few at a time, however many are asked for.
    struct Pieces<'x>(&'x [u8], usize);

    impl Stretches for Pieces<'_> {
        type Error = std::convert::Infallible;

        fn at(&mut self, position: u64) -> Result<&[u8], Self::Error> {
            // Cut at the same places each time, as the chunks of a blob are.
            let start = (position as usize).min(self.0.len());
            let end = (start / self.1 + 1) * self.1;
            Ok(&self.0[start..end.min(self.0.len())])
        }
    }

    fn decoded(name: &str, body: &[u8], stretch: usize, most: usize) -> Vec<u8> {
        // Something stands on both sides of a body.
        let mail = [b"=\r".as_slice(), body, b"\nA= "].concat();
        let range = 2..2 + body.len() as u64;
        let mut decoding = Decoding::new(name, range).expect("known");
        let mut out = Vec::new();
        loop {
            // A copy goes on where the first one was.
            let mut next = decoding;
            let Ok(given) = next.decode(&mut Pieces(&mail, stretch), most, &mut out);
            assert!(given <= most);
            if given == 0 {
                return out;
            }
            decoding = next;
        }
    }

    #[test]
    fn a_body_cut_anywhere_decodes_as_the_whole() {
        const PIECES: &[&[u8]] = &[
            b"=", b"\r", b"\n", b"\r\n", b" ", b"\t", b"a", b"4", b"1F", b"=41", b"=3d", b"=\r\n",
            b"=  \r\n", b"SGVs", b"bG8=", b"-", b"+/", b"\xe9", b"  ", b"==", b"=\n",
        ];
        let mut choice = Choice(17);
        for _ in 0..40_000 {
            let body: Vec<u8> = (0..choice.below(9))
                .flat_map(|_| PIECES[choice.below(PIECES.len())])
                .copied()
                .collect();
            let (stretch, most) = (1 + choice.below(6), 1 + choice.below(6));
            for (name, whole) in [
                ("7BIT", mail_parser::Encoding::None),
                ("base64", mail_parser::Encoding::Base64),
                ("Quoted-Printable", mail_parser::Encoding::QuotedPrintable),
            ] {
                let expected = whole.decode(&body);
                let given = decoded(name, &body, stretch, most);
                assert_eq!(given, expected.as_ref(), "{name} {body:?} {stretch} {most}");
            }
        }
    }

    #[test]
    fn the_body_of_a_part_decodes_by_what_the_part_says() {
        let body: &[u8] = b"=41QUJD";
        for encoding in [
            TransferEncoding::SevenBit,
            TransferEncoding::EightBit,
            TransferEncoding::Binary,
            TransferEncoding::QuotedPrintable,
            TransferEncoding::Base64,
            TransferEncoding::Other("x-uuencode".to_owned()),
        ] {
            let mut decoding = Decoding::of(&encoding, 0..body.len() as u64);
            let mut out = Vec::new();
            let Ok(_) = decoding.decode(&mut { body }, 100, &mut out);
            assert_eq!(
                out,
                encoding.decoder().decode(body).as_ref(),
                "{encoding:?}"
            );
        }
    }

    /// Whoever stops a body to go on later gets the same, and reads no more of
    /// it at once than it has a mind to, whatever has to be looked at ahead.
    #[test]
    fn a_body_that_is_stopped_goes_on_from_there() {
        struct Stopped<'x> {
            bytes: &'x [u8],
            looks: usize,
        }
        impl Stretches for Stopped<'_> {
            type Error = ();
            fn at(&mut self, position: u64) -> Result<&[u8], ()> {
                self.looks = self.looks.checked_sub(1).ok_or(())?;
                let start = (position as usize).min(self.bytes.len());
                let end = (start / 8 + 1) * 8;
                Ok(&self.bytes[start..end.min(self.bytes.len())])
            }
        }
        let long = [b' '; 200];
        for (name, body) in [
            (
                "quoted-printable",
                [b"a", &long[..], b"b= ", &long, b"\r\nc"].concat(),
            ),
            (
                "quoted-printable",
                [b"=", &long[..], b"x\r=\r=41", &long, b"\r\r\n"].concat(),
            ),
            ("base64", b"QUJD\r\nQQ==".repeat(20)),
            ("7bit", b"plain\r\n".repeat(20)),
        ] {
            let whole = decoded(name, &body, body.len() + 4, 7);
            let range = 0..body.len() as u64;
            let start = Decoding::new(name, range).expect("known");
            let (mut decoding, mut out, mut stops) = (start, Vec::new(), 0);
            loop {
                let mut bytes = Stopped {
                    bytes: &body,
                    looks: 5,
                };
                match decoding.decode(&mut bytes, 1 << 20, &mut out) {
                    Ok(_) => break,
                    Err(()) => stops += 1,
                }
                assert!(stops < body.len(), "{name} goes on");
            }
            assert_eq!(out, whole, "{name}");
            let (mut passing, mut left) = (start, u64::MAX);
            while passing
                .pass(
                    &mut Stopped {
                        bytes: &body,
                        looks: 5,
                    },
                    &mut left,
                )
                .is_err()
            {}
            assert_eq!(u64::MAX - left, whole.len() as u64, "{name}");
            assert!(stops > 1);
        }
    }

    /// Blanks are looked at once, wherever the pieces are cut.
    #[test]
    fn a_line_of_blanks_is_not_gone_through_for_each_piece() {
        struct Counted<'x>(&'x [u8], usize);
        impl Stretches for Counted<'_> {
            type Error = std::convert::Infallible;
            fn at(&mut self, position: u64) -> Result<&[u8], Self::Error> {
                self.1 += 1;
                let start = position as usize;
                Ok(&self.0[start..self.0.len().min(start + 64)])
            }
        }
        for end in [&b"x"[..], b"\r\n"] {
            let body = [vec![b' '; 100_000], end.to_vec()].concat();
            let mut bytes = Counted(&body, 0);
            let range = 0..body.len() as u64;
            let mut decoding = Decoding::new("quoted-printable", range).expect("known");
            let mut out = Vec::new();
            while decoding.decode(&mut bytes, 100, &mut out).expect("read") > 0 {}
            let reads = 4 * body.len();
            assert!(bytes.1 < reads, "{} reads", bytes.1);
        }
    }

    #[test]
    fn what_is_stored_is_skipped_without_being_read() {
        let mut raw = Decoding::raw(5..9);
        assert_eq!(raw.skip_unread(3), 0);
        let mut out = Vec::new();
        let Ok(1) = raw.decode(&mut b"012345678".as_slice(), 9, &mut out) else {
            panic!("one byte is left");
        };
        assert_eq!(out, b"8");
        assert_eq!(Decoding::raw(5..9).skip_unread(7), 3);
        let mut encoded = Decoding::new("base64", 0..8).expect("known");
        assert_eq!(encoded.skip_unread(3), 3);
    }
}
