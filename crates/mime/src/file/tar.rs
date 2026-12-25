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
pub(super) fn list(file: &mut FileReader<'_>, listing: &mut Listing) -> Result<(), End> {
    let mut position = 0;
    let mut is_after_zeros = false;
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
                    listing.name(&text(&long));
                } else {
                    for path in paths(&long) {
                        listing.name(path);
                    }
                }
            }
            // A link and a folder have no bytes, whatever they say.
            b'1' | b'2' | b'3' | b'4' | b'5' | b'6' => size = 0,
            _ => {
                let name = text(&block[..100]);
                listing.count(BLOCK)?;
                listing.name(&name);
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

/// The values of `path` among the records of `long`: the length of each, a
/// blank, a name, `=`, a value and the end of a line.
fn paths(long: &[u8]) -> impl Iterator<Item = &[u8]> {
    // The lengths may lie, so each line is taken for what it is.
    long.split(|&byte| byte == b'\n').filter_map(|record| {
        let at = record.windows(6).position(|bytes| bytes == b" path=")?;
        Some(&record[at + 6..])
    })
}
