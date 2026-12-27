//! The entries of a zip (APPNOTE 6.3.10).
//!
//! The directory is at the end, and each file has a header of its own before
//! it. Tools go by the directory; some, that read an archive as it comes or
//! repair it, go by the headers. Both are read. Where they differ, where two
//! directories may be the one, or where a file stands in none, the archive is
//! unread, with the names of all.

use std::hash::{DefaultHasher, Hash, Hasher};

use super::reader::FileReader;
use super::{End, Listing, Unread};

const FILE: &[u8; 4] = b"PK\x03\x04";
const ENTRY: &[u8; 4] = b"PK\x01\x02";
const LARGE_END: &[u8; 4] = b"PK\x06\x06";
const LARGE_PLACE: &[u8; 4] = b"PK\x06\x07";
const DIRECTORY_END: &[u8; 4] = b"PK\x05\x06";

/// The bytes of the end of the directory, without its comment.
const END_BYTES: usize = 22;

/// The directories that are read of one archive.
const DIRECTORIES_MAX: usize = 4;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from(u16_at(bytes, at)) | u32::from(u16_at(bytes, at + 2)) << 16
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from(u32_at(bytes, at)) | u64::from(u32_at(bytes, at + 4)) << 32
}

/// Where a directory may end, and whether its comment ends with the file.
struct Candidate {
    position: u64,
    is_exact: bool,
}

/// What looks like the end of a directory, in the bytes one may stand in.
fn candidates(file: &mut FileReader<'_>) -> Result<Vec<Candidate>, Unread> {
    const COMMENT_MAX: usize = u16::MAX as usize;
    let size = file.size()?;
    let start = size.saturating_sub((END_BYTES + COMMENT_MAX) as u64);
    let end = file.bytes(start, END_BYTES + COMMENT_MAX)?;
    let ends = end.windows(END_BYTES).enumerate();
    let ends = ends.filter(|(_, bytes)| bytes.starts_with(DIRECTORY_END));
    let candidates = ends.map(|(at, bytes)| Candidate {
        position: start + at as u64,
        is_exact: at + END_BYTES + usize::from(u16_at(bytes, 20)) == end.len(),
    });
    Ok(candidates.collect())
}

/// Whether tools take `file` for a zip, whatever it starts with.
pub(super) fn has_end(file: &mut FileReader<'_>) -> Result<bool, Unread> {
    Ok(!candidates(file)?.is_empty())
}

/// Whether the file ends where a zip does, as one ends that nothing holds.
pub(super) fn has_end_of_all(file: &mut FileReader<'_>) -> Result<bool, Unread> {
    Ok(candidates(file)?.iter().any(|end| end.is_exact))
}

pub(super) fn list(file: &mut FileReader<'_>, listing: &mut Listing<'_>) -> Result<(), End> {
    let ends = candidates(file)?;
    let Some(last) = ends.last().map(|end| end.position) else {
        return files_from(file, 0, u64::MAX, listing);
    };
    // Some tools take the last end, whatever its comment is, and others one
    // whose comment ends with the file. The end of a zip that is stored in this
    // one is neither.
    let is_taken = |end: &&Candidate| end.is_exact || end.position == last;
    let ends: Vec<Candidate> = ends
        .into_iter()
        .rev()
        .filter(|end| is_taken(&end))
        .collect();
    listing.found.is_unread |= !matches!(ends[..], [Candidate { is_exact: true, .. }]);
    for end in ends.iter().take(DIRECTORIES_MAX) {
        match directory(file, end.position, listing) {
            Err(End::Stopped) => return Err(End::Stopped),
            // The others may be the one a tool reads.
            Err(End::Unread) => listing.found.is_unread = true,
            Ok(()) => {}
        }
    }
    if ends.len() > 1 {
        // Whoever cannot tell which one counts goes by the files themselves.
        files_from(file, 0, u64::MAX, listing)?;
    }
    Ok(())
}

/// Reads the headers of the files that stand from `position` to `end` one after
/// the other, as a tool does that repairs an archive or reads it as it comes.
fn files_from(
    file: &mut FileReader<'_>,
    mut position: u64,
    end: u64,
    listing: &mut Listing<'_>,
) -> Result<(), End> {
    listing.found.is_unread = true;
    while position < end
        && let Some(local) = Local::read(file, position, listing)?
        // Where the next one is stands after the file then.
        && !local.has_size_after
    {
        position = local.end + u64::from(local.size);
    }
    Ok(())
}

/// A file as the directory has it.
struct Listed {
    position: u64,
    size: u64,
    name: u64,
    has_size_after: bool,
}

fn hash(name: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

/// Where a directory is, as its end says.
struct Place {
    entries: u64,
    size: u64,
    offset: u64,
    /// Where the directory has to end.
    end: u64,
}

fn place(
    file: &mut FileReader<'_>,
    position: u64,
    listing: &mut Listing<'_>,
) -> Result<Place, End> {
    let end: [u8; END_BYTES] = file.array(position)?.ok_or(End::Unread)?;
    let place = Place {
        entries: u16_at(&end, 10).into(),
        size: u32_at(&end, 12).into(),
        offset: u32_at(&end, 16).into(),
        end: position,
    };
    let is_large = place.entries == u16::MAX.into()
        || place.size == u32::MAX.into()
        || place.offset == u32::MAX.into();
    // An archive in several files, of which this is one, or so it says.
    let disks = [u16_at(&end, 4), u16_at(&end, 6)];
    listing.found.is_unread |= disks.iter().any(|&disk| disk != 0 && disk != u16::MAX);
    const LARGE_PLACE_BYTES: usize = 20;
    let before = position.checked_sub(LARGE_PLACE_BYTES as u64);
    let Some(before) = before.filter(|_| is_large) else {
        return Ok(place);
    };
    let large_place: [u8; LARGE_PLACE_BYTES] = file.array(before)?.ok_or(End::Unread)?;
    if !large_place.starts_with(LARGE_PLACE) {
        return Ok(place);
    }
    // Where it says it is, or right before, when bytes stand before the
    // archive.
    const LARGE_END_BYTES: usize = 56;
    let nearest = before.checked_sub(LARGE_END_BYTES as u64);
    for position in [Some(u64_at(&large_place, 8)), nearest]
        .into_iter()
        .flatten()
    {
        if let Some(large) = file.array::<LARGE_END_BYTES>(position)?
            && large.starts_with(LARGE_END)
        {
            return Ok(Place {
                entries: u64_at(&large, 32),
                size: u64_at(&large, 40),
                offset: u64_at(&large, 48),
                end: position,
            });
        }
    }
    listing.found.is_unread = true;
    Ok(place)
}

/// Reads the directory whose end is at `position`, then the header of each file.
fn directory(
    file: &mut FileReader<'_>,
    position: u64,
    listing: &mut Listing<'_>,
) -> Result<(), End> {
    let place = place(file, position, listing)?;
    if place.entries == 0 && place.size == 0 && place.end == 0 {
        // An empty archive is its end and nothing else.
        return Ok(());
    }
    // Where it says it is, and right before its end: the two differ when bytes
    // stand before the archive, a program that opens it for instance.
    let nearest = place.end.checked_sub(place.size);
    let is_nearest = match nearest {
        Some(nearest) => is_at(file, nearest, ENTRY)?,
        None => false,
    };
    let is_said = is_at(file, place.offset, ENTRY)?;
    let is_same = nearest == Some(place.offset);
    let before = nearest.and_then(|nearest| nearest.checked_sub(place.offset));
    let (start, before) = match (nearest, before) {
        (Some(nearest), Some(before)) if is_nearest => {
            if is_said && !is_same {
                listing.found.is_unread = true;
                entries(file, place.offset, place.end, 0, listing)?;
            }
            (nearest, before)
        }
        _ => {
            // One of the numbers is wrong. Tools go by the other.
            listing.found.is_unread = true;
            if let Some(nearest) = nearest.filter(|_| is_nearest) {
                entries(file, nearest, place.end, 0, listing)?;
            }
            if !is_said {
                return files_from(file, 0, u64::MAX, listing);
            }
            (place.offset, 0)
        }
    };
    let (files, end) = entries(file, start, place.end, before, listing)?;
    // The count has 16 bits, and tools write what is left of a larger one.
    let count = files.len() as u64;
    if end != place.end || (count != place.entries && count % 65_536 != place.entries) {
        listing.found.is_unread = true;
    }
    each_file(file, files, start, listing)
}

fn is_at(file: &mut FileReader<'_>, position: u64, mark: &[u8]) -> Result<bool, Unread> {
    Ok(file.bytes(position, mark.len())? == mark)
}

/// The entries of the directory from `position` on, `end` at most, and where
/// they end. `before` is what is to be added to the places they say.
fn entries(
    file: &mut FileReader<'_>,
    mut position: u64,
    end: u64,
    before: u64,
    listing: &mut Listing<'_>,
) -> Result<(Vec<Listed>, u64), End> {
    const ENTRY_BYTES: usize = 46;
    let mut files = Vec::new();
    while position < end {
        let Some(entry) = file.array::<ENTRY_BYTES>(position)? else {
            break;
        };
        if !entry.starts_with(ENTRY) {
            break;
        }
        let lengths = [28, 30, 32].map(|at| usize::from(u16_at(&entry, at)));
        let [name_length, extra_length, comment_length] = lengths;
        let after = file.bytes(position + ENTRY_BYTES as u64, name_length + extra_length)?;
        listing.count(ENTRY_BYTES + after.len())?;
        let (name, extra) = after.split_at_checked(name_length).ok_or(End::Unread)?;
        take_name(name, extra, listing)?;
        let flags = u16_at(&entry, 8);
        listing.found.is_locked |= is_encrypted(flags);
        let (size, offset) = sizes(&entry, extra);
        files.push(Listed {
            position: before.checked_add(offset).ok_or(End::Unread)?,
            size,
            name: hash(name),
            has_size_after: flags & 8 != 0,
        });
        position += (ENTRY_BYTES + name_length + extra_length + comment_length) as u64;
    }
    Ok((files, position))
}

/// Of a file whose content is encrypted, or whose name is as well.
fn is_encrypted(flags: u16) -> bool {
    flags & (1 | 1 << 6 | 1 << 13) != 0
}

/// The fields of the `extra` bytes of an entry.
fn extra_fields(mut extra: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let (header, rest) = extra.split_at_checked(4)?;
        let (field, rest) = rest.split_at_checked(u16_at(header, 2).into())?;
        extra = rest;
        Some((u16_at(header, 0), field))
    })
}

/// The compressed size and the place an entry gives, in the large form when the
/// short one says so.
fn sizes(entry: &[u8], extra: &[u8]) -> (u64, u64) {
    const LARGE: u16 = 1;
    let mut large = extra_fields(extra)
        .find(|(id, _)| *id == LARGE)
        .map_or(&[][..], |(_, field)| field);
    // In this order, those alone that are not in the entry.
    let [_, size, offset] = [24, 20, 42].map(|at| {
        let short = u32_at(entry, at);
        if short == u32::MAX
            && let Some((field, rest)) = large.split_at_checked(8)
        {
            large = rest;
            return u64_at(field, 0);
        }
        short.into()
    });
    (size, offset)
}

fn take_name(name: &[u8], extra: &[u8], listing: &mut Listing<'_>) -> Result<(), End> {
    /// The name again, in UTF-8, after a version and the sum of the other one.
    const UNICODE: u16 = 0x7075;
    let is_folder = |name: &[u8]| name.ends_with(b"/");
    if !is_folder(name) {
        listing.name(name)?;
    }
    let others = extra_fields(extra).filter(|(id, _)| *id == UNICODE);
    for name in others.filter_map(|(_, field)| field.get(5..)) {
        if !is_folder(name) {
            listing.name(name)?;
        }
    }
    Ok(())
}

/// The header before a file.
struct Local {
    /// Where the file starts.
    end: u64,
    size: u32,
    name: u64,
    has_size_after: bool,
}

impl Local {
    /// The one at `position`, if there is, whose names `listing` takes.
    fn read(
        file: &mut FileReader<'_>,
        position: u64,
        listing: &mut Listing<'_>,
    ) -> Result<Option<Self>, End> {
        const BYTES: usize = 30;
        let Some(header) = file.array::<BYTES>(position)? else {
            return Ok(None);
        };
        if !header.starts_with(FILE) {
            return Ok(None);
        }
        let lengths = [26, 28].map(|at| usize::from(u16_at(&header, at)));
        let after = file.bytes(position + BYTES as u64, lengths.iter().sum())?;
        listing.count(BYTES + after.len())?;
        let Some((name, extra)) = after.split_at_checked(lengths[0]) else {
            return Ok(None);
        };
        take_name(name, extra, listing)?;
        let flags = u16_at(&header, 6);
        listing.found.is_locked |= is_encrypted(flags);
        Ok(Some(Self {
            end: position + (BYTES + after.len()) as u64,
            size: u32_at(&header, 18),
            name: hash(name),
            has_size_after: flags & 8 != 0,
        }))
    }
}

/// Reads the header of each of the `files` of the directory at `directory`, and
/// looks for files between them that it does not have.
fn each_file(
    file: &mut FileReader<'_>,
    mut files: Vec<Listed>,
    directory: u64,
    listing: &mut Listing<'_>,
) -> Result<(), End> {
    /// The longest sizes and sum that may stand after a file.
    const SIZES_MAX: u64 = 24;
    // In the order of the bytes, so that no piece is decoded twice.
    files.sort_unstable_by_key(|listed| listed.position);
    let mut last = None;
    let mut end = 0;
    for (listed, next) in files.iter().zip(
        files
            .iter()
            .skip(1)
            .map(|listed| listed.position)
            .chain([directory]),
    ) {
        if end == 0 && listed.position > 0 && is_at(file, 0, FILE)? {
            files_from(file, 0, listed.position, listing)?;
        }
        if last.replace(listed.position) == Some(listed.position) {
            // Two entries are one file: what its header says was taken.
            listing.found.is_unread = true;
            continue;
        }
        let Some(local) = Local::read(file, listed.position, listing)? else {
            listing.found.is_unread = true;
            continue;
        };
        listing.found.is_unread |= local.name != listed.name;
        end = local.end.checked_add(listed.size).ok_or(End::Unread)?;
        if end > next {
            // Two files share bytes, or one goes on into the directory.
            listing.found.is_unread = true;
            continue;
        }
        let room = if listed.has_size_after { SIZES_MAX } else { 0 };
        let between = (next - end).min(room + FILE.len() as u64);
        let between = file.bytes(end, between as usize)?;
        let hidden = between.windows(FILE.len()).position(|bytes| bytes == FILE);
        if let Some(at) = hidden {
            files_from(file, end + at as u64, next, listing)?;
        }
    }
    Ok(())
}
