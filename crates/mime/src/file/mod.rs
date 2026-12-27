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
mod layout;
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

pub use kinds::{FileKind, Format, extension, extension_of_type, saved_name};
pub(crate) use kinds::{compressed_extension, cut_extensions, held_extension, known_extension};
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
    /// Those a reader may take that cuts before its end a name that is not well
    /// written: one without the quotes it needs, for instance.
    pub cut_ends: BTreeSet<&'static str>,
    /// What a compressed file is once it is decompressed: `exe` for
    /// `setup.exe.gz`.
    pub compressed: BTreeSet<&'static str>,
    /// What each type the part declares says, by [`extension_of_type`].
    pub declared: BTreeSet<&'static str>,
}

impl FileNames {
    pub(crate) fn memory(&self) -> usize {
        let count = [&self.ends, &self.cut_ends, &self.compressed, &self.declared]
            .iter()
            .map(|ends| ends.len())
            .sum::<usize>();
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
    /// Whether it is an archive with several files that are nothing to run, and
    /// all of it was read.
    pub has_several_files: bool,
    /// Whether it is an archive with scripts that are parts of a project, and
    /// all of it was read: beside or below a file that only a project has, such
    /// as `package.json`, or in a folder of an archive with several other files.
    pub is_project: bool,
}

/// The most names that are taken of one archive: four of each entry, for a zip has
/// each twice, and twice in each place.
const NAMES_MAX: usize = 4 * ARCHIVE_ENTRIES_MAX;

/// The bytes of the longest name that is taken whole: as many as a zip may give one.
/// No system has a file with a path as long.
const NAME_MAX: usize = u16::MAX as usize;

/// What an archive says it holds, as it is read.
struct Listing<'x> {
    goes_on: &'x dyn Fn() -> bool,
    found: Examined,
    entries: usize,
    names: usize,
    bytes: usize,
    /// Whether it has files where OpenDocument keeps macros.
    has_scripts: bool,
    /// Of the two files each OpenDocument has, those that were seen.
    has_manifest: bool,
    has_content: bool,
    layout: layout::Layout,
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

impl<'x> Listing<'x> {
    fn new(goes_on: &'x dyn Fn() -> bool) -> Self {
        Self {
            goes_on,
            found: Examined::default(),
            entries: 0,
            names: 0,
            bytes: 0,
            has_scripts: false,
            has_manifest: false,
            has_content: false,
            layout: layout::Layout::default(),
        }
    }

    /// Fails once the reading has to stop. Whatever goes through the bytes of a name
    /// or a header asks it, for these are held and the file is not asked.
    fn step(&self) -> Result<(), End> {
        if (self.goes_on)() {
            Ok(())
        } else {
            Err(End::Stopped)
        }
    }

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

    /// Takes the `name` of a file it holds, and each name some tool may take for it.
    fn name(&mut self, name: &[u8]) -> Result<(), End> {
        // Some tools end a name at a NUL.
        const LISTS: [&str; 2] = ["/script-lc.xml", "/script-lb.xml"];
        for name in name.split(|&byte| byte == 0) {
            self.step()?;
            self.names += 1;
            if self.names > NAMES_MAX {
                return Err(End::Unread);
            }
            // The end of a name says what the file is.
            let rest = name.len().saturating_sub(NAME_MAX);
            self.found.is_unread |= rest > 0;
            let name = String::from_utf8_lossy(&name[rest..]);
            self.found.names.extend(held_extension(&name));
            self.found.names.extend(compressed_extension(&name));
            let lower = name.to_ascii_lowercase().replace('\\', "/");
            // A program of macOS is a folder.
            if lower.contains(".app/contents/macos/") {
                self.found.names.extend(known_extension(".app"));
            }
            // The office suite writes the lists of its libraries in a document
            // without a macro too.
            let is_folder = lower.ends_with('/');
            if !is_folder {
                self.layout.take(&lower);
            }
            let is_list = LISTS.iter().any(|list| lower.ends_with(list));
            self.has_scripts |= !is_folder
                && (lower.starts_with("scripts/") || lower.starts_with("basic/") && !is_list);
            self.has_manifest |= lower == "meta-inf/manifest.xml";
            self.has_content |= lower == "content.xml";
            self.found.has_macros |= lower.rsplit('/').next() == Some("vbaproject.bin")
                || lower.starts_with("xl/macrosheets/");
            self.found.is_office_zip |= lower == "[content_types].xml";
        }
        Ok(())
    }
}

/// Says what `file` is and holds. `expected` are the extensions its names and
/// its type give it, those of [`FileNames::compressed`] among them: one that is
/// named as an archive and reads as none is unread, a zip is looked for behind
/// other bytes, as tools do, and one that is named as a drawing is searched for
/// scripts, whatever it starts with.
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
    /// Those that may have macros, and no name of their own for it.
    const OPEN_DOCUMENTS: &[&str] = &["odt", "ott", "ods", "ots", "odp", "otp", "odg"];
    let mut listing = Listing::new(file.budget());
    match look(file, expected, &mut listing) {
        Ok(()) => {}
        Err(End::Unread) => listing.found.is_unread = true,
        Err(End::Stopped) => return Err(Stopped),
    }
    let is_open_document = listing.has_manifest && listing.has_content;
    let is_named_so = expected.iter().any(|end| OPEN_DOCUMENTS.contains(end));
    let mut found = listing.found;
    found.is_office_zip |= is_open_document;
    found.has_macros |= listing.has_scripts && (is_open_document || is_named_so);
    // What a tool may read otherwise, or what nobody sees, is no project. Nor are
    // the files of a message, which Outlook shows one beside the other.
    let is_plain = !found.is_unread && !found.is_locked && found.format != Some(Format::Tnef);
    found.has_several_files = is_plain && listing.layout.has_several_files();
    found.is_project = is_plain && listing.layout.is_project();
    Ok(found)
}

fn kinds_of(ends: &[&str]) -> impl Iterator<Item = FileKind> {
    ends.iter().filter_map(|end| FileKind::of_extension(end))
}

/// Whether what opens a file called by one of the `expected` ends reads a zip,
/// and `format` is none it reads too: it looks for the end of the zip.
fn is_opened_as_a_zip(expected: &[&str], format: Option<Format>) -> bool {
    expected
        .iter()
        .any(|&end| match FileKind::of_extension(end) {
            Some(FileKind::Archive) => matches!(end, "zip" | "zipx"),
            Some(kind) => {
                Format::Zip.is_usual_for(kind)
                    && !format.is_some_and(|format| format.is_usual_for(kind))
            }
            None => false,
        })
}

/// Reads the entries of `format`, if it is that of an archive, for as long as
/// they read: whether it is one.
fn list(
    file: &mut FileReader<'_>,
    format: Format,
    expected: &[&str],
    listing: &mut Listing<'_>,
) -> Result<bool, Stopped> {
    let listed = match format {
        Format::Rar5 => rar::list_5(file, listing),
        Format::Rar4 => rar::list_4(file, listing),
        Format::Tar => tar::list(file, listing),
        Format::Tnef => tnef::list(file, listing),
        Format::Gzip => gzip::list(file, expected, listing),
        // Nobody knows what it holds, but by its own name.
        Format::Compressed if gzip::says_what_it_holds(expected) => Ok(()),
        Format::Compressed | Format::ClosedArchive => Err(End::Unread),
        _ => return Ok(false),
    };
    match listed {
        Ok(()) => {}
        Err(End::Unread) => listing.found.is_unread = true,
        Err(End::Stopped) => return Err(Stopped),
    }
    Ok(true)
}

fn look(
    file: &mut FileReader<'_>,
    expected: &[&str],
    listing: &mut Listing<'_>,
) -> Result<(), End> {
    /// Those of OpenDocument that are one text of XML.
    const FLAT_DOCUMENTS: &[&str] = &["fodt", "fods", "fodp", "fodg"];
    let is_archive = kinds_of(expected).any(|kind| kind == FileKind::Archive);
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
        Some(Format::Compound) => compound::look(file, &mut listing.found)?,
        Some(Format::Rtf) => listing.found.is_active = scan::holds_an_object(file)?,
        _ => {}
    }
    // A browser goes by the name or the type, whatever the file starts with.
    let is_drawing = kinds_of(expected).any(|kind| kind == FileKind::Drawing);
    if is_drawing || format == Some(Format::Svg) {
        let holds = scan::in_a_drawing(file)?;
        listing.found.is_active |= holds == scan::Holds::Wanted;
        listing.found.is_unread |= holds == scan::Holds::Disputed;
    }
    let is_flat = expected.iter().any(|end| FLAT_DOCUMENTS.contains(end));
    if is_flat || format == Some(Format::FlatDocument) {
        let holds = scan::in_a_flat_document(file)?;
        listing.found.has_macros |= holds == scan::Holds::Wanted;
        listing.found.is_unread |= holds == scan::Holds::Disputed;
    }
    if let Some(format) = format
        && list(file, format, expected, listing).map_err(|Stopped| End::Stopped)?
    {
        // Behind another archive too. One that holds a zip as it is has the end
        // of that one, and something after it.
        let is_zip = zip::has_end_of_all(file)?
            || is_opened_as_a_zip(expected, Some(format)) && zip::has_end(file)?;
        if is_zip {
            listing.found.is_unread = true;
            return zip::list(file, listing);
        }
        return Ok(());
    }
    // A zip may stand behind anything else: its tools look for the end of it.
    // Those of other files do not, and an old document may hold a new one.
    if is_archive || format.is_none() || is_opened_as_a_zip(expected, format) {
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
