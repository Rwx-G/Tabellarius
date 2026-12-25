//! What a file of a message is, and what it says it holds, for who decides
//! whether it may be taken.
//!
//! Nothing is decompressed, and no password is tried. Of an archive the
//! directory alone is read; of a compound file the names of its streams; of a
//! drawing and of rich text whether they hold what runs. What cannot be read is
//! said to be unread, and never clean: an archive is read as common tools read
//! it, and one that two tools may read otherwise is unread too, with the names
//! either may find.

mod compound;
mod gzip;
mod kinds;
mod rar;
mod reader;
mod scan;
mod tar;
mod tnef;
mod zip;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use tabellarius_types::limits::{ARCHIVE_DIRECTORY_MAX_BYTES, ARCHIVE_ENTRIES_MAX};

pub use kinds::{FileKind, Format, extension, extension_of_type, without_loose_end};
pub(crate) use kinds::{compressed_extension, cut_extensions, known_extension};
pub use reader::FileReader;

/// Why the bytes of a file are not given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// The reading was told to stop.
    Stopped,
    /// Reading it costs more than its size allows.
    TooLong,
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stopped => "the reading was told to stop",
            Self::TooLong => "the file takes more to read than its size allows",
        })
    }
}

impl Error for Unread {}

/// The reading of a file was told to stop: nothing is known of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Unread::Stopped.fmt(f)
    }
}

impl Error for Stopped {}

/// The ends of the names a part gives its file, as far as
/// [`FileKind::extensions`] has them. All of them count: a sender may write
/// several names, and readers do not take the same one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileNames {
    /// The [`extension`] of each name.
    pub ends: BTreeSet<&'static str>,
    /// Those a reader may take that cuts a name before its end, when
    /// [`file_names_differ`](crate::Part::file_names_differ).
    pub cut_ends: BTreeSet<&'static str>,
    /// What a compressed file is once it is decompressed: `exe` for
    /// `setup.exe.gz`.
    pub compressed: BTreeSet<&'static str>,
}

impl FileNames {
    pub(crate) fn memory(&self) -> usize {
        let count = self.ends.len() + self.cut_ends.len() + self.compressed.len();
        // A node of the tree has room for eleven.
        count * 11 * size_of::<&str>()
    }
}

/// What a file is and holds, by its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Examined {
    /// What it is; `None` when nothing here knows it, a text for instance.
    pub format: Option<Format>,
    /// The ends of the names of the files it says it holds, as far as
    /// [`FileKind::extensions`] has them.
    pub names: BTreeSet<&'static str>,
    /// What the files it holds are, where their bytes are not compressed.
    pub formats: BTreeSet<Format>,
    /// Whether it holds macros of an office suite.
    pub has_macros: bool,
    /// Whether it holds what runs, or what it opens: a script in a drawing, an
    /// object in rich text.
    pub is_active: bool,
    /// Whether some of it is encrypted.
    pub is_locked: bool,
    /// Whether it holds something nobody read, or that others may read
    /// otherwise: it is damaged, it passes a limit, it lies about itself, or
    /// its directory is compressed.
    pub is_unread: bool,
    /// Whether it is a document of the office suites that are a zip.
    pub is_office_zip: bool,
}

/// What an archive says it holds, as it is read.
#[derive(Default)]
struct Listing {
    found: Examined,
    entries: usize,
    bytes: usize,
}

/// The directory of an archive is not read further: it is unread.
enum End {
    Unread,
    Stopped,
}

impl From<Unread> for End {
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::Stopped => Self::Stopped,
            Unread::TooLong => Self::Unread,
        }
    }
}

impl Listing {
    /// Counts one entry, or one more name of an entry, of `bytes` bytes.
    fn count(&mut self, bytes: usize) -> Result<(), End> {
        self.entries += 1;
        self.bytes += bytes;
        // An archive may name each entry twice.
        if self.entries > 2 * ARCHIVE_ENTRIES_MAX || self.bytes > ARCHIVE_DIRECTORY_MAX_BYTES {
            return Err(End::Unread);
        }
        Ok(())
    }

    /// Takes the `name` of a file it holds.
    fn name(&mut self, name: &[u8]) {
        // Some tools end a name at a NUL.
        for name in name.split(|&byte| byte == 0) {
            let name = String::from_utf8_lossy(name);
            self.found.names.extend(known_extension(&name));
            self.found.names.extend(compressed_extension(&name));
            let lower = name.to_ascii_lowercase().replace('\\', "/");
            self.found.has_macros |= lower.rsplit('/').next() == Some("vbaproject.bin")
                || lower.starts_with("xl/macrosheets/");
            self.found.is_office_zip |= lower == "[content_types].xml";
        }
    }
}

/// Says what `file` is and holds. `expected` are the extensions its names and
/// its type give it, those of [`FileNames::compressed`] among them: one that is named as an archive and reads as none is
/// unread, and a zip is looked for behind other bytes then, as tools do.
///
/// ```
/// use tabellarius_mime::{Bodies, Format, examine, read};
///
/// let mail = b"\nPK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
/// let message = read(mail);
/// let mut bodies = Bodies::new(&message, mail);
/// let found = examine(&mut bodies.file(0, &|| true)?, &["zip"])?;
/// assert_eq!(found.format, Some(Format::Zip));
/// assert!(!found.is_unread && found.names.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// [`Stopped`] when the reading was told to stop.
pub fn examine(file: &mut FileReader<'_>, expected: &[&str]) -> Result<Examined, Stopped> {
    let mut listing = Listing::default();
    match look(file, expected, &mut listing) {
        Ok(()) => {}
        Err(End::Unread) => listing.found.is_unread = true,
        Err(End::Stopped) => return Err(Stopped),
    }
    Ok(listing.found)
}

fn look(file: &mut FileReader<'_>, expected: &[&str], listing: &mut Listing) -> Result<(), End> {
    let mut kinds = expected
        .iter()
        .filter_map(|end| FileKind::of_extension(end));
    let is_archive = kinds.any(|kind| kind == FileKind::Archive);
    // A piece holds more than the head.
    let head = file.at(0)?;
    let is_empty = head.is_empty();
    let mut format = kinds::format_of(&head[..head.len().min(kinds::HEAD_BYTES)]);
    if head.starts_with(b"MZ")
        && let Some(at) = file.array(0x3c)?
        && let Some(signature) = file.array::<4>(u32::from_le_bytes(at).into())?
        && kinds::is_program(&signature)
    {
        format = Some(Format::Executable);
    }
    listing.found.format = format;
    match format {
        Some(Format::Zip) => return zip::list(file, listing),
        Some(Format::Rar5) => return rar::list_5(file, listing),
        Some(Format::Rar4) => return rar::list_4(file, listing),
        Some(Format::Tar) => return tar::list(file, listing),
        Some(Format::Tnef) => return tnef::list(file, listing),
        Some(Format::Gzip) => return gzip::list(file, expected, listing),
        // Nobody knows what it holds, but by its own name.
        Some(Format::Compressed) => {
            listing.found.is_unread = !gzip::says_what_it_holds(expected);
            return Ok(());
        }
        Some(Format::ClosedArchive) => return Err(End::Unread),
        Some(Format::Compound) => compound::look(file, &mut listing.found)?,
        Some(Format::Svg) => listing.found.is_active = scan::holds(file, &scan::DRAWING)?,
        Some(Format::Rtf) => listing.found.is_active = scan::holds(file, &scan::RICH_TEXT)?,
        _ => {}
    }
    // A zip may stand behind anything else: its tools look for the end of it.
    // Those of other files do not, and an old document may hold a new one.
    let is_known = matches!(format, Some(format) if format.kind() != FileKind::Archive);
    if is_archive || !is_known {
        if zip::has_end(file)? {
            listing.found.format.get_or_insert(Format::Zip);
            // Whoever goes by the start of it sees something else.
            listing.found.is_unread = true;
            return zip::list(file, listing);
        }
        if is_archive && !is_empty {
            return Err(End::Unread);
        }
    }
    Ok(())
}
