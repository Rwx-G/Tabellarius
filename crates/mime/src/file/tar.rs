//! The entries of a tar (POSIX.1-2001, and what GNU tar adds).

use super::reader::FileReader;
use super::{End, Listing};

const BLOCK: usize = 512;

/// The longest name, or list of attributes, that is read of one entry.
const LONG_MAX: u64 = 1024 * 1024;

/// Whether `head` starts with the header of an entry. The old format has no
/// mark, so it is the sum that says it.
pub(super) fn is_header(head: &[u8]) -> bool {
    head.first_chunk()
        .is_some_and(|block| block[0] != 0 && has_its_sum(block))
}

fn has_its_sum(block: &[u8; BLOCK]) -> bool {
    /// The field of the sum counts as blanks.
    const SUM: std::ops::Range<usize> = 148..156;
    let blanks = SUM.len() as u64 * u64::from(b' ');
    let others = block.iter().enumerate().filter(|(at, _)| !SUM.contains(at));
    let sum = blanks + others.map(|(_, &byte)| u64::from(byte)).sum::<u64>();
    number(&block[SUM]) == Some(sum)
}

/// A number in octal, or in binary when its first bit is set.
fn number(field: &[u8]) -> Option<u64> {
    if field[0] & 0x80 != 0 {
        let digits = [&[field[0] & 0x7f], &field[1..]].concat();
        return digits.into_iter().try_fold(0_u64, |all, byte| {
            Some(all.checked_mul(256)? + u64::from(byte))
        });
    }
    let digits = field.trim_ascii_start();
    let end = digits.iter().position(|byte| !(b'0'..=b'7').contains(byte));
    let digits = &digits[..end.unwrap_or(digits.len())];
    if digits.is_empty() {
        return None;
    }
    let digits = std::str::from_utf8(digits).ok()?;
    u64::from_str_radix(digits, 8).ok()
}

/// Damage is stepped over, as GNU tar does: it looks for the next header.
pub(super) fn list(file: &mut FileReader<'_>, listing: &mut Listing<'_>) -> Result<(), End> {
    let mut position = 0;
    let mut is_after_zeros = false;
    // What the attributes before an entry say of its size.
    let mut said_size: Option<u64> = None;
    loop {
        let block: [u8; BLOCK] = match file.array(position)? {
            Some(block) => block,
            // Tools take an archive that ends without a mark.
            None if file.at(position)?.is_empty() => return Ok(()),
            None => return Err(End::Unread),
        };
        position += BLOCK as u64;
        if block.iter().all(|&byte| byte == 0) {
            // Two of them are the end, and one alone is not.
            if is_after_zeros {
                return Ok(());
            }
            is_after_zeros = true;
            continue;
        }
        listing.found.is_unread |= is_after_zeros;
        is_after_zeros = false;
        let size = number(&block[124..136]).filter(|_| has_its_sum(&block));
        let Some(mut size) = size else {
            listing.found.is_unread = true;
            continue;
        };
        let text = |field: &[u8]| {
            let end = field.iter().position(|&byte| byte == 0);
            field[..end.unwrap_or(field.len())].to_vec()
        };
        match block[156] {
            // The name of the next entry, or its attributes.
            b'L' | b'x' | b'X' | b'g' => {
                if size > LONG_MAX {
                    return Err(End::Unread);
                }
                let long = file.bytes(position, size as usize)?;
                listing.count(long.len())?;
                if block[156] == b'L' {
                    listing.name(&text(&long))?;
                } else {
                    let attributes = Attributes::of(&long, listing)?;
                    for name in attributes.names {
                        listing.name(name)?;
                    }
                    listing.found.is_unread |= attributes.is_disputed;
                    // Those of all the entries that follow give no size that
                    // tools agree on.
                    if block[156] == b'g' {
                        listing.found.is_unread |= attributes.size.is_some();
                    } else {
                        said_size = attributes.size.or(said_size);
                    }
                }
            }
            kind => {
                // It counts, and a tool that does not know it goes on
                // elsewhere.
                if let Some(said) = said_size.take() {
                    listing.found.is_unread |= said != size;
                    size = said;
                }
                // A link and a folder have no bytes, whatever they say.
                if matches!(kind, b'1'..=b'6') {
                    size = 0;
                } else {
                    let mut name = text(&block[..100]);
                    // The folders of a long name, in the form of POSIX alone.
                    let folders = text(&block[345..500]);
                    if block[257..263] == *b"ustar\0" && !folders.is_empty() {
                        name = [&folders[..], b"/", &name].concat();
                    }
                    listing.count(BLOCK)?;
                    listing.name(&name)?;
                }
            }
        }
        let padded = size.checked_next_multiple_of(BLOCK as u64);
        let end = padded.and_then(|padded| position.checked_add(padded));
        let end = end.ok_or(End::Unread)?;
        // An entry that is cut short.
        if size > 0 && file.at(end - 1)?.is_empty() {
            return Err(End::Unread);
        }
        position = end;
    }
}

/// What the attributes of an entry say that counts here.
#[derive(Default)]
struct Attributes<'x> {
    names: Vec<&'x [u8]>,
    size: Option<u64>,
    /// Whether two tools may read them otherwise.
    is_disputed: bool,
}

impl<'x> Attributes<'x> {
    /// Reads the records in `long`: the length of each, a blank, a name, `=`, a
    /// value and the end of a line.
    fn of(long: &'x [u8], listing: &Listing<'_>) -> Result<Self, End> {
        let mut read = Self::default();
        let mut rest = long;
        while !rest.is_empty() {
            listing.step()?;
            let Some((record, after)) = record(rest) else {
                // Tools stop here, or go by the lines.
                read.is_disputed = true;
                for line in rest.split(|&byte| byte == b'\n') {
                    listing.step()?;
                    let blank = line.iter().position(|&byte| byte == b' ');
                    read.take(&line[blank.map_or(0, |at| at + 1)..]);
                }
                break;
            };
            read.take(record);
            rest = after;
        }
        Ok(read)
    }

    /// Takes a record without its length and the end of its line.
    fn take(&mut self, record: &'x [u8]) {
        let Some(at) = record.iter().position(|&byte| byte == b'=') else {
            self.is_disputed = true;
            return;
        };
        let (name, value) = (&record[..at], &record[at + 1..]);
        match name {
            b"path" | b"GNU.sparse.name" => self.names.push(value),
            b"size" => {
                let size = std::str::from_utf8(value).ok();
                let size = size.and_then(|size| size.parse().ok());
                self.is_disputed |= size.is_none() || self.size.is_some_and(|_| self.size != size);
                self.size = size.or(self.size);
            }
            _ => return,
        }
        self.is_disputed |= value.contains(&b'\n');
    }
}

/// The first record of `rest`, by its length, and what is after it: none when
/// the length is no number, or the line does not end where it says.
fn record(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let blank = rest.iter().position(|&byte| byte == b' ')?;
    let length = std::str::from_utf8(&rest[..blank]).ok()?.parse().ok()?;
    let (record, after) = rest.split_at_checked(length)?;
    let record = record.get(blank + 1..)?.strip_suffix(b"\n")?;
    Some((record, after))
}
