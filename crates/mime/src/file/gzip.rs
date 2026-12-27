//! The name of the one file in a gzip (RFC 1952).

use super::kinds::{FileKind, known_extension};
use super::reader::FileReader;
use super::{End, Listing};

/// The longest name that is read.
const NAME_MAX: usize = 4096;

/// Without a name in it, the file is what its own name says: `expected` has the
/// end of that.
pub(super) fn list(
    file: &mut FileReader<'_>,
    expected: &[&str],
    listing: &mut Listing<'_>,
) -> Result<(), End> {
    const EXTRA: u8 = 4;
    const NAME: u8 = 8;
    let Some([.., flags, _, _, _, _, _, _]) = file.array::<10>(0)? else {
        return Err(End::Unread);
    };
    let mut position = 10;
    if flags & EXTRA != 0 {
        let length = file.array(position)?.ok_or(End::Unread)?;
        position += 2 + u64::from(u16::from_le_bytes(length));
    }
    if flags & NAME != 0 {
        let name = file.bytes(position, NAME_MAX)?;
        let end = name.iter().position(|&byte| byte == 0);
        let name = &name[..end.ok_or(End::Unread)?];
        listing.name(name)?;
        if let Some(end) = known_extension(&String::from_utf8_lossy(name)) {
            let is_said = says_what_it_holds(&[expected, &[end]].concat());
            return if is_said { Ok(()) } else { Err(End::Unread) };
        }
    }
    if says_what_it_holds(expected) {
        Ok(())
    } else {
        Err(End::Unread)
    }
}

/// Whether the names of a compressed file say what it is once it is not, as in
/// `report.xml.gz`. A drawing may hold a script, and nobody reads it here.
pub(super) fn says_what_it_holds(expected: &[&str]) -> bool {
    let mut kinds = expected
        .iter()
        .filter_map(|end| FileKind::of_extension(end));
    let is_drawing = kinds.clone().any(|kind| kind == FileKind::Drawing);
    !is_drawing && kinds.any(|kind| kind != FileKind::Archive)
}
