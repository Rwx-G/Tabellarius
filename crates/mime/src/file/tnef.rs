//! The files in a `winmail.dat` (MS-OXTNEF): what Outlook makes of a message it
//! sends to another server of its kind. A message that is in one is another of
//! these, which is read too, and no other in that.

use super::kinds::{format_of, is_program};
use super::reader::FileReader;
use super::{End, Format, Listing};

pub(super) const START: &[u8] = b"\x78\x9f\x3e\x22";

/// The longest name, and the longest list of properties, that are read.
const TEXT_MAX: usize = 1024 * 1024;

pub(super) fn list(file: &mut FileReader<'_>, listing: &mut Listing<'_>) -> Result<(), End> {
    list_one(file, listing, false)
}

fn list_one(
    file: &mut FileReader<'_>,
    listing: &mut Listing<'_>,
    is_held: bool,
) -> Result<(), End> {
    const HEADER: usize = 9;
    const TITLE: u32 = 0x0001_8010;
    const DATA: u32 = 0x0006_800f;
    const PROPERTIES: u32 = 0x0006_9005;
    // After the mark, a key of two bytes.
    let mut position = START.len() as u64 + 2;
    loop {
        let Some(header) = file.array::<HEADER>(position)? else {
            // The end, or something that is cut before its own.
            return if file.at(position)?.is_empty() {
                Ok(())
            } else {
                Err(End::Unread)
            };
        };
        let number = |at: usize| {
            u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        if !matches!(header[0], 1 | 2) {
            return Err(End::Unread);
        }
        let length = number(5);
        position += HEADER as u64;
        let limit = (length as usize).min(TEXT_MAX);
        listing.count(HEADER)?;
        match number(1) {
            TITLE => {
                let title = file.bytes(position, limit)?;
                listing.count(title.len())?;
                listing.name(&title)?;
            }
            // The whole name, where the title has the short one of DOS.
            PROPERTIES => {
                let properties = file.bytes(position, limit)?;
                listing.count(properties.len())?;
                let mut held = Vec::new();
                let read = names(&properties, listing, &mut held);
                if matches!(read, Err(End::Stopped)) {
                    return read;
                }
                for message in held {
                    list_held(file, message, listing, is_held)?;
                }
                read?;
            }
            DATA => {
                let head = file.bytes(position, limit.min(4096))?;
                let format = format_of(&head).or_else(|| {
                    let at = u32::from_le_bytes(*head.get(0x3c..)?.first_chunk()?);
                    let new = head.get(usize::try_from(at).ok()?..)?;
                    let is_one = head.starts_with(b"MZ") && is_program(new);
                    is_one.then_some(Format::Executable)
                });
                if format == Some(Format::Tnef) {
                    let message = file.bytes(position, limit)?;
                    listing.count(message.len())?;
                    list_held(file, &message, listing, is_held)?;
                }
                listing.found.formats.extend(format);
            }
            _ => {}
        }
        // A sum of two bytes follows.
        position += u64::from(length) + 2;
        if file.at(position - 1)?.is_empty() {
            return Err(End::Unread);
        }
    }
}

/// Reads a `message` that `file` holds, unless `file` is held itself.
fn list_held(
    file: &FileReader<'_>,
    message: &[u8],
    listing: &mut Listing<'_>,
    is_held: bool,
) -> Result<(), End> {
    let read = if is_held {
        Err(End::Unread)
    } else {
        list_one(&mut file.beside(message), listing, true)
    };
    match read {
        Err(End::Unread) => {
            listing.found.is_unread = true;
            Ok(())
        }
        read => read,
    }
}

/// Takes the names among the `properties` of a file, and adds the messages they
/// hold to `held`.
fn names<'x>(
    properties: &'x [u8],
    listing: &mut Listing<'_>,
    held: &mut Vec<&'x [u8]>,
) -> Result<(), End> {
    const OBJECT: u16 = 0x3701;
    const IS_OBJECT: u16 = 0x0d;
    const NAMED_FROM: u16 = 0x8000;
    const SEVERAL: u16 = 0x1000;
    const EXTENSION: u16 = 0x3703;
    const SHORT_NAME: u16 = 0x3704;
    const LONG_NAME: u16 = 0x3707;
    const UNICODE: u16 = 0x1f;
    let mut rest = properties;
    let mut take = |length: usize| {
        let (taken, after) = rest.split_at_checked(length).ok_or(End::Unread)?;
        rest = after;
        Ok::<_, End>(taken)
    };
    fn number(bytes: &[u8]) -> Result<usize, End> {
        let number = bytes.first_chunk().ok_or(End::Unread)?;
        usize::try_from(u32::from_le_bytes(*number)).map_err(|_| End::Unread)
    }
    let padded = |length: usize| length.checked_next_multiple_of(4).ok_or(End::Unread);
    for _ in 0..number(take(4)?)? {
        listing.step()?;
        let tag = take(4)?;
        let kind = u16::from_le_bytes([tag[0], tag[1]]);
        let id = u16::from_le_bytes([tag[2], tag[3]]);
        if id >= NAMED_FROM {
            // Its set, then a number or a name.
            take(16)?;
            if number(take(4)?)? == 0 {
                take(4)?;
            } else {
                let length = number(take(4)?)?;
                take(padded(length)?)?;
            }
        }
        let fixed = match kind & !SEVERAL {
            0x02 | 0x03 | 0x04 | 0x0a | 0x0b => Some(4),
            0x05 | 0x06 | 0x07 | 0x14 | 0x40 => Some(8),
            0x48 => Some(16),
            0x0d | 0x1e | UNICODE | 0x102 => None,
            _ => return Err(End::Unread),
        };
        // One value of a fixed size has no count.
        let count = if kind & SEVERAL != 0 || fixed.is_none() {
            number(take(4)?)?
        } else {
            1
        };
        for _ in 0..count {
            listing.step()?;
            let length = match fixed {
                Some(length) => length,
                None => number(take(4)?)?,
            };
            let value = take(padded(length)?)?;
            let value = &value[..length];
            if id == OBJECT && kind & !SEVERAL == IS_OBJECT {
                // Its class, then a message in this format, or an object of
                // another program.
                match value.get(16..).filter(|held| held.starts_with(START)) {
                    Some(message) => held.push(message),
                    None => listing.found.is_unread = true,
                }
            }
            if !matches!(id, EXTENSION | SHORT_NAME | LONG_NAME) {
                continue;
            }
            if kind & !SEVERAL == UNICODE {
                let (units, _) = value.as_chunks();
                let units = units.iter().copied().map(u16::from_le_bytes);
                let name: String = char::decode_utf16(units)
                    .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect();
                listing.name(name.as_bytes())?;
            } else {
                listing.name(value)?;
            }
        }
    }
    Ok(())
}
