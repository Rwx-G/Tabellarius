//! The entries of a RAR archive, whose headers stand one before each file. They
//! are not compressed, and they may be encrypted: then nothing is named.

use super::reader::{FileReader, PIECE};
use super::{End, Listing};

pub(super) const START_5: &[u8] = b"Rar!\x1a\x07\x01\x00";
pub(super) const START_4: &[u8] = b"Rar!\x1a\x07\x00";

/// The longest header version 5 may have.
const HEADER_MAX: u64 = 2 * 1024 * 1024;

/// Reads the numbers of a header one after the other.
struct Fields<'x>(&'x [u8]);

impl<'x> Fields<'x> {
    fn take(&mut self, length: usize) -> Option<&'x [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    /// A number of seven bits in each byte, the lowest first.
    fn number(&mut self) -> Option<u64> {
        let mut number = 0;
        for place in 0..10 {
            let byte = self.take(1)?[0];
            number |= u64::from(byte & 0x7f).checked_shl(7 * place)?;
            if byte & 0x80 == 0 {
                return Some(number);
            }
        }
        None
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(*self.take(2)?.first_chunk()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(*self.take(4)?.first_chunk()?))
    }
}

pub(super) fn list_5(file: &mut FileReader<'_>, listing: &mut Listing<'_>) -> Result<(), End> {
    let mut position = START_5.len() as u64;
    loop {
        // The sum of the header, its length and as much as the length may take.
        let start = file.bytes(position, 4 + 3)?;
        let mut fields = Fields(&start);
        let sum = fields.u32().ok_or(End::Unread)?;
        let length = fields.number().ok_or(End::Unread)?;
        let before = (start.len() - fields.0.len()) as u64;
        if length == 0 || length > HEADER_MAX {
            return Err(End::Unread);
        }
        let header = file.bytes(position + 4, (before - 4 + length) as usize)?;
        listing.count(header.len())?;
        // A tool that sees the damage goes on otherwise than this.
        if sum_of(&header, listing)? != sum {
            listing.found.is_unread = true;
        }
        position += before + length;
        let header = header.get(before as usize - 4..).unwrap_or_default();
        if header.len() as u64 != length {
            return Err(End::Unread);
        }
        let block = block_5(header).ok_or(End::Unread)?;
        listing.found.is_locked |= block.is_locked;
        if let Some(file) = block.file {
            if !file.is_folder {
                listing.name(file.name)?;
            }
            let records = file.records.ok_or(End::Unread)?;
            listing.found.is_locked |= is_encrypted(records, listing)?;
        }
        match block.next {
            Next::After(data) => {
                position = position.checked_add(data).ok_or(End::Unread)?;
                if data > 0 && file.at(position - 1)?.is_empty() {
                    return Err(End::Unread);
                }
            }
            Next::End => return Ok(()),
        }
    }
}

enum Next {
    /// The next block, after as many bytes of data.
    After(u64),
    End,
}

/// What the header of a block of version 5 says.
struct Block<'x> {
    next: Next,
    /// The file it is of.
    file: Option<File<'x>>,
    /// Whether all that follows is encrypted, the names among it.
    is_locked: bool,
}

struct File<'x> {
    name: &'x [u8],
    is_folder: bool,
    /// What else is said of it; none when that is not where the header says.
    records: Option<&'x [u8]>,
}

/// Reads the `header` of a block of version 5.
fn block_5(header: &[u8]) -> Option<Block<'_>> {
    const FILE: u64 = 2;
    const ENCRYPTION: u64 = 4;
    const END: u64 = 5;
    let mut fields = Fields(header);
    let kind = fields.number()?;
    let flags = fields.number()?;
    let extra = if flags & 1 != 0 { fields.number()? } else { 0 };
    let data = if flags & 2 != 0 { fields.number()? } else { 0 };
    let mut file = None;
    if kind == FILE {
        const IS_FOLDER: u64 = 1;
        let about = fields.number()?;
        fields.number()?; // The size of the file.
        fields.number()?; // Its attributes.
        if about & 2 != 0 {
            fields.take(4)?;
        }
        if about & 4 != 0 {
            fields.take(4)?;
        }
        fields.number()?; // How it is compressed.
        fields.number()?; // The system it comes from.
        let length = usize::try_from(fields.number()?).ok()?;
        let name = fields.take(length)?;
        let extra = usize::try_from(extra).ok();
        let start = extra.and_then(|extra| header.len().checked_sub(extra));
        file = Some(File {
            name,
            is_folder: about & IS_FOLDER != 0,
            records: start.and_then(|start| header.get(start..)),
        });
    }
    let is_last = matches!(kind, ENCRYPTION | END);
    Some(Block {
        next: if is_last {
            Next::End
        } else {
            Next::After(data)
        },
        file,
        is_locked: kind == ENCRYPTION,
    })
}

/// Whether one of the records of a file says that it is encrypted.
fn is_encrypted(records: &[u8], listing: &Listing<'_>) -> Result<bool, End> {
    const ENCRYPTION: u64 = 1;
    let mut fields = Fields(records);
    while let Some(length) = fields.number() {
        listing.step()?;
        let Some(record) = usize::try_from(length)
            .ok()
            .and_then(|length| fields.take(length))
        else {
            return Ok(false);
        };
        if Fields(record).number() == Some(ENCRYPTION) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn list_4(file: &mut FileReader<'_>, listing: &mut Listing<'_>) -> Result<(), End> {
    const HEADER: usize = 7;
    const ARCHIVE: u8 = 0x73;
    const FILE: u8 = 0x74;
    const END: u8 = 0x7b;
    const HAS_DATA: u16 = 0x8000;
    let mut position = START_4.len() as u64;
    loop {
        let start = file.bytes(position, HEADER)?;
        if start.is_empty() {
            // Older archives have no block that ends them.
            return Ok(());
        }
        let mut fields = Fields(&start);
        let read = (|| {
            let sum = fields.u16()?;
            let kind = fields.take(1)?[0];
            Some((sum, kind, fields.u16()?, fields.u16()?))
        })();
        let (sum, kind, flags, length) = read.ok_or(End::Unread)?;
        if usize::from(length) < HEADER {
            return Err(End::Unread);
        }
        let header = file.bytes(position, length.into())?;
        listing.count(header.len())?;
        if header.len() != usize::from(length) {
            return Err(End::Unread);
        }
        // Half of the sum of what follows it.
        if crc32(&header[2..]) as u16 != sum {
            listing.found.is_unread = true;
        }
        let mut data = 0;
        match kind {
            ARCHIVE => {
                // The headers that follow are encrypted.
                if flags & 0x80 != 0 {
                    listing.found.is_locked = true;
                    return Ok(());
                }
            }
            FILE => {
                const ENCRYPTED: u16 = 0x04;
                let (size, name) = file_4(&header[HEADER..], flags).ok_or(End::Unread)?;
                data = size;
                if let Some(name) = name {
                    take_name_4(name, flags, listing)?;
                }
                listing.found.is_locked |= flags & ENCRYPTED != 0;
            }
            END => return Ok(()),
            _ if flags & HAS_DATA != 0 => {
                let size = Fields(&header[HEADER..]).u32().ok_or(End::Unread)?;
                data = size.into();
            }
            _ => {}
        }
        position += u64::from(length);
        position = position.checked_add(data).ok_or(End::Unread)?;
        if data > 0 && file.at(position - 1)?.is_empty() {
            return Err(End::Unread);
        }
    }
}

/// Reads the header of a file of version 4: the size of its data, and its name
/// unless it is a folder.
fn file_4(header: &[u8], flags: u16) -> Option<(u64, Option<&[u8]>)> {
    const FOLDER: u16 = 0xe0;
    const LARGE: u16 = 0x100;
    let mut fields = Fields(header);
    let mut size = u64::from(fields.u32()?);
    // The size of the file, its system, its sum, its time and its method.
    fields.take(4 + 1 + 4 + 4 + 2)?;
    let length = fields.u16()?;
    fields.take(4)?;
    if flags & LARGE != 0 {
        size |= u64::from(fields.u32()?) << 32;
        fields.take(4)?;
    }
    let name = fields.take(length.into())?;
    Some((size, (flags & FOLDER != FOLDER).then_some(name)))
}

/// Takes both forms of a `name` of version 4: tools take one or the other.
fn take_name_4(name: &[u8], flags: u16, listing: &mut Listing<'_>) -> Result<(), End> {
    const UNICODE: u16 = 0x200;
    let end = name.iter().position(|&byte| byte == 0);
    match end.filter(|_| flags & UNICODE != 0) {
        Some(end) => {
            listing.name(&name[..end])?;
            listing.name(wide_name(&name[..end], &name[end + 1..]).as_bytes())
        }
        None => listing.name(name),
    }
}

/// The name version 4 writes as its difference with a `narrow` one: two bits
/// for each step say how the next characters are written.
fn wide_name(narrow: &[u8], encoded: &[u8]) -> String {
    let mut fields = Fields(encoded);
    let mut units: Vec<u16> = Vec::new();
    let mut read = || {
        let high = u16::from(fields.take(1)?[0]) << 8;
        let (mut steps, mut left) = (0_u8, 0);
        loop {
            if left == 0 {
                steps = fields.take(1)?[0];
                left = 4;
            }
            match steps >> 6 {
                0 => units.push(fields.take(1)?[0].into()),
                1 => units.push(high | u16::from(fields.take(1)?[0])),
                2 => units.push(fields.u16()?),
                _ => {
                    // As many characters of the narrow name.
                    let count = fields.take(1)?[0];
                    let shift = (count & 0x80 != 0).then(|| fields.take(1));
                    let shift = shift.map_or(Some(None), |shift| shift.map(Some))?;
                    for _ in 0..usize::from(count & 0x7f) + 2 {
                        let byte = *narrow.get(units.len())?;
                        units.push(match shift {
                            Some(shift) => high | u16::from(byte.wrapping_add(shift[0])),
                            None => byte.into(),
                        });
                    }
                }
            }
            steps <<= 2;
            left -= 1;
        }
    };
    // It is over when there is no more to read.
    let _: Option<()> = read();
    String::from_utf16_lossy(&units)
}

/// The sum both versions have of their headers (ISO 3309).
fn crc32(bytes: &[u8]) -> u32 {
    !added(!0, bytes)
}

/// The same of a long header, unless the reading has to stop.
fn sum_of(header: &[u8], listing: &Listing<'_>) -> Result<u32, End> {
    let mut sum = !0;
    for piece in header.chunks(PIECE) {
        listing.step()?;
        sum = added(sum, piece);
    }
    Ok(!sum)
}

fn added(sum: u32, bytes: &[u8]) -> u32 {
    static TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut at = 0;
        while at < table.len() {
            let mut value = at as u32;
            let mut bit = 0;
            while bit < 8 {
                value = (value >> 1) ^ if value & 1 == 1 { 0xedb8_8320 } else { 0 };
                bit += 1;
            }
            table[at] = value;
            at += 1;
        }
        table
    };
    bytes.iter().fold(sum, |sum, &byte| {
        (sum >> 8) ^ TABLE[usize::from(sum as u8 ^ byte)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sum_is_that_of_the_standard() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    /// Each of the four ways a character is written.
    #[test]
    fn a_wide_name_is_read_beside_the_narrow_one() {
        let steps = 0b0001_1011;
        let encoded = [4, steps, b'a', 0x10, 0xe9, 0, 0];
        assert_eq!(wide_name(b"???.exe", &encoded), "a\u{410}\u{e9}.e");
        let shifted = [4, 0b1100_0000, 0x80, 1];
        assert_eq!(wide_name(b"ab", &shifted), "\u{462}\u{463}");
        assert_eq!(wide_name(b"ab", &[]), "");
    }
}
