//! The names in a compound file (MS-CFB): what Office wrote before 2007, and
//! the packages of the Windows Installer.
//!
//! The entries of its directory stand in sectors, whose chain is in a table,
//! whose own sectors are in another chain. No chain is followed: an entry has
//! 128 bytes and every sector starts at a multiple of that, so all of them are
//! found in one pass, those of a directory a tool finds and this does not among
//! them.

use super::reader::FileReader;
use super::{Examined, Format, Unread};

/// How a compound file starts.
pub(super) const START: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

/// The bytes of one entry.
const ENTRY: usize = 128;

/// The class of the root of a package, a patch and a transform: `000C108?-0000-
/// 0000-C000-000000000046`, without its first byte.
const INSTALLER: &[u8] = b"\x10\x0c\0\0\0\0\0\xc0\0\0\0\0\0\0\x46";

pub(super) fn look(file: &mut FileReader<'_>, found: &mut Examined) -> Result<(), Unread> {
    let mut is_a_show = false;
    let mut position = 0;
    loop {
        let piece = file.at(position)?;
        let (entries, _) = piece.as_chunks::<ENTRY>();
        let whole = entries.len() * ENTRY;
        if whole == 0 {
            break;
        }
        for entry in entries {
            let Some((name, kind)) = named(entry) else {
                continue;
            };
            match (name.as_str(), kind) {
                // Beside them, `_VBA_PROJECT_CUR` is the folder of both.
                ("_vba_project" | "vba", _) => found.has_macros = true,
                ("encryptedpackage", STREAM) => found.is_locked = true,
                ("powerpoint document", STREAM) => is_a_show = true,
                // A message of Outlook, whose files are in streams of their own.
                (name, STORAGE) if name.starts_with("__attach_version1.0_") => {
                    found.is_unread = true;
                }
                (_, ROOT) if entry[81..96] == *INSTALLER => {
                    found.format = Some(Format::Installer);
                }
                _ => {}
            }
        }
        position += whole as u64;
    }
    if is_a_show && !found.has_macros {
        found.has_macros = has_macros_of_a_show(file)?;
    }
    Ok(())
}

const STORAGE: u8 = 1;
const STREAM: u8 = 2;
const ROOT: u8 = 5;

/// The name in lower case and the kind of an `entry`, when it looks like one
/// that is in use.
fn named(entry: &[u8]) -> Option<(String, u8)> {
    let length = usize::from(u16::from_le_bytes([entry[64], entry[65]]));
    let kind = entry[66];
    // Most sectors hold something else.
    if !matches!(kind, STORAGE | STREAM | ROOT) || !(4..=64).contains(&length) || length % 2 == 1 {
        return None;
    }
    let (units, _) = entry[..length - 2].as_chunks();
    let units: Vec<u16> = units.iter().copied().map(u16::from_le_bytes).collect();
    let name = String::from_utf16(&units).ok()?;
    Some((name.to_lowercase(), kind))
}

/// Whether the presentation says that it has macros. They are compressed in its
/// one stream, beside a record (MS-PPT, `VBAInfoContainer`) that says so.
fn has_macros_of_a_show(file: &mut FileReader<'_>) -> Result<bool, Unread> {
    /// The end of the header of the container, and the header of its atom.
    const HEADERS: &[u8] = b"\xff\x03\x14\0\0\0\x02\0\0\x04\x0c\0\0\0";
    /// After the headers: the place of the macros, then whether there are any.
    const RECORD: usize = HEADERS.len() + 8;
    let mut kept: Vec<u8> = Vec::new();
    let mut position = 0;
    loop {
        let piece = file.at(position)?;
        if piece.is_empty() {
            return Ok(false);
        }
        position += piece.len() as u64;
        kept.extend_from_slice(piece);
        let mut records = kept.windows(RECORD);
        if records.any(|record| record.starts_with(HEADERS) && record[RECORD - 4] == 1) {
            return Ok(true);
        }
        kept.drain(..kept.len().saturating_sub(RECORD - 1));
    }
}
