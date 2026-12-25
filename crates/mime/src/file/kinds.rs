//! What a file may be, by the end of its name, by its declared type and by the
//! first bytes of it. The tables here are the only ones: whoever judges a file
//! goes by a [`FileKind`], and a document that lists them derives it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use tabellarius_types::text::shows_nothing;

/// Declares [`FileKind`] with the ends of the names of each, so that no kind
/// is without a line in the table.
macro_rules! file_kinds {
    ($($(#[$about:meta])* $kind:ident = [$($extension:literal)*],)*) => {
        /// A kind of file, for who decides what may be taken.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum FileKind {
            $($(#[$about])* $kind,)*
        }

        impl FileKind {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$kind,)*];

            /// The ends of names that say a file is of this kind, in lower
            /// case, without the dot.
            pub const fn extensions(self) -> &'static [&'static str] {
                match self {
                    $(Self::$kind => &[$($extension,)*],)*
                }
            }
        }
    };
}

file_kinds! {
    /// What runs, installs or mounts when it is opened.
    Program = [
        "exe" "scr" "pif" "cpl" "dll" "ocx" "sys" "drv" "xll" "wll" "lnk" "hta" "chm" "jse"
        "vbe" "wsf" "wsh" "wsc" "sct" "shb" "msc" "msi" "msp" "mst" "msix" "msixbundle" "appx"
        "appxbundle" "appinstaller" "application" "appref-ms" "gadget" "jar" "jnlp" "apk" "xapk"
        "aab" "ipa" "scf" "settingcontent-ms" "library-ms" "search-ms" "diagcab" "cab" "iso" "img"
        "vhd" "vhdx" "dmg" "pkg" "udf" "app" "appcontent-ms" "msu" "wsb" "searchconnector-ms"
        "diagcfg" "xbap" "hlp" "shs" "deb" "rpm" "webpnp" "printerexport" "osd" "its" "bgi"
    ],
    /// A name that is the end of an address as often as that of a program of
    /// the first PCs: `www.example.com`.
    OldProgram = ["com"],
    /// A program that is a text, which developers send each other.
    Script = [
        "js" "mjs" "cjs" "vb" "vbs" "ps1" "ps1xml" "psm1" "psd1" "psc1" "bat" "cmd" "reg" "ws"
        "inf" "msh1" "msh2" "mshxml" "msh1xml" "msh2xml" "ps2" "ps2xml" "psc2" "psdm1" "pssc"
        "pyw" "pyz" "pyzw" "command" "scpt" "fxp"
    ],
    /// A program that honest projects have among their files, and nobody sends
    /// alone: compiled Python, and what starts an application on Linux.
    ProjectScript = ["pyc" "pyo" "desktop"],
    /// A document or a database that has macros by its name.
    MacroDocument = [
        "docm" "dotm" "xlsm" "xltm" "xlam" "xlm" "xla" "pptm" "potm" "ppam" "ppsm" "sldm" "ppa"
        "mdb" "mde" "accdb" "accde" "accdr" "accda" "ade" "adp"
        "mam" "mda" "mdt" "mdw" "mdz" "vsmacros"
    ],
    /// A page a browser opens, with what runs in it.
    Page = ["html" "htm" "xhtml" "xht" "shtml" "mht" "mhtml" "htc"],
    /// A drawing a browser opens, which may hold a script.
    Drawing = ["svg" "svgz"],
    /// What leads elsewhere, or holds other files to open.
    Shortcut = [
        "url" "website" "webloc" "rdp" "one" "onepkg" "iqy" "dqy" "oqy" "rqy" "slk" "udl" "asx"
        "theme" "grp" "prf" "ops" "vsw" "xnk" "mad" "maf" "mag" "maq" "mas" "mau" "mav" "maw"
        "isp"
        // A program of FoxPro, and the work of a machine tool.
        "prg"
    ],
    /// Rich text, which may hold an object.
    RichText = ["rtf"],
    /// A document of an office suite whose name says it has no macro.
    Document = [
        "doc" "dot" "docx" "dotx" "xls" "xlt" "xlsx" "xltx" "xlsb" "ppt" "pot" "pps" "pptx"
        "potx" "ppsx" "odt" "ott" "ods" "ots" "odp" "otp" "odg" "vsd" "vsdx" "pub" "pages"
        "numbers" "key" "epub" "wps" "msg" "wbk"
        "wiz" "fodt" "fods" "fodp" "fodg"
    ],
    /// PDF.
    Pdf = ["pdf"],
    /// Files in one, or one that is compressed.
    Archive = [
        "zip" "zipx" "rar" "r00" "7z" "tar" "tgz" "taz" "tbz" "tbz2" "txz" "tzst" "gz" "bz2" "xz"
        "lz" "lzma" "zst" "z" "ace" "arj" "lzh" "lha" "alz" "egg" "uue" "xxe" "cpio" "wim"
    ],
    /// The files of a message of Outlook, in one that few others open.
    OutlookFiles = ["tnef"],
    /// A picture.
    Picture = [
        "png" "jpg" "jpeg" "jpe" "jfif" "gif" "webp" "bmp" "tif" "tiff" "ico" "heic" "heif"
        "avif" "psd"
    ],
    /// A sound or a film.
    Media = [
        "mp3" "m4a" "aac" "wav" "ogg" "oga" "opus" "flac" "amr" "mp4" "m4v" "mov" "avi" "mkv"
        "webm" "mpg" "mpeg" "3gp" "wmv" "wma"
    ],
    /// A text without a layout, data and the sources of programs among them.
    Text = [
        "txt" "log" "md" "csv" "tsv" "json" "xml" "yaml" "yml" "toml" "ini" "conf" "css" "c" "h"
        "cpp" "hpp" "rs" "go" "py" "rb" "pl" "php" "java" "kt" "cs" "ts" "tsx" "sh" "sql" "tex"
        "diff" "patch" "srt"
    ],
    /// An appointment.
    Calendar = ["ics" "vcs"],
    /// A card of somebody.
    Contact = ["vcf"],
    /// A signature, a certificate or a key.
    Signature = ["p7s" "p7m" "p7c" "sig" "asc" "gpg" "pgp" "cer" "crt" "pem" "der"],
    /// A message.
    Message = ["eml"],
}

/// The types senders declare, by the end of the name a file of that type gets.
const TYPES: &[(&str, &str)] = &[
    ("application/x-msdownload", "exe"),
    ("application/x-msdos-program", "exe"),
    ("application/x-dosexec", "exe"),
    ("application/x-executable", "exe"),
    ("application/x-elf", "exe"),
    ("application/x-mach-binary", "exe"),
    ("application/vnd.microsoft.portable-executable", "exe"),
    ("application/exe", "exe"),
    ("application/x-exe", "exe"),
    ("application/x-winexe", "exe"),
    ("application/x-msi", "msi"),
    ("application/x-ms-installer", "msi"),
    ("application/x-ms-shortcut", "lnk"),
    ("application/hta", "hta"),
    ("application/vnd.ms-htmlhelp", "chm"),
    ("application/java-archive", "jar"),
    ("application/x-java-archive", "jar"),
    ("application/x-java-jnlp-file", "jnlp"),
    ("application/vnd.android.package-archive", "apk"),
    ("application/vnd.ms-cab-compressed", "cab"),
    ("application/x-iso9660-image", "iso"),
    ("application/x-cd-image", "iso"),
    ("application/x-apple-diskimage", "dmg"),
    ("application/x-virtualbox-vhd", "vhd"),
    ("application/javascript", "js"),
    ("application/x-javascript", "js"),
    ("application/ecmascript", "js"),
    ("text/javascript", "js"),
    ("text/x-javascript", "js"),
    ("text/ecmascript", "js"),
    ("text/vbscript", "vbs"),
    ("text/scriptlet", "sct"),
    ("application/vnd.debian.binary-package", "deb"),
    ("application/x-debian-package", "deb"),
    ("application/x-rpm", "rpm"),
    ("application/x-desktop", "desktop"),
    ("application/x-bat", "bat"),
    ("application/x-msdos-batch", "bat"),
    ("application/x-powershell", "ps1"),
    ("application/vnd.ms-word.document.macroenabled.12", "docm"),
    ("application/vnd.ms-word.template.macroenabled.12", "dotm"),
    ("application/vnd.ms-excel.sheet.macroenabled.12", "xlsm"),
    ("application/vnd.ms-excel.template.macroenabled.12", "xltm"),
    ("application/vnd.ms-excel.addin.macroenabled.12", "xlam"),
    (
        "application/vnd.ms-powerpoint.presentation.macroenabled.12",
        "pptm",
    ),
    (
        "application/vnd.ms-powerpoint.template.macroenabled.12",
        "potm",
    ),
    (
        "application/vnd.ms-powerpoint.addin.macroenabled.12",
        "ppam",
    ),
    (
        "application/vnd.ms-powerpoint.slideshow.macroenabled.12",
        "ppsm",
    ),
    ("application/msaccess", "accdb"),
    ("application/x-msaccess", "mdb"),
    ("text/html", "html"),
    ("application/xhtml+xml", "xhtml"),
    ("image/svg+xml", "svg"),
    ("application/x-mswinurl", "url"),
    ("application/internet-shortcut", "url"),
    ("application/x-rdp", "rdp"),
    ("application/onenote", "one"),
    ("application/msonenote", "one"),
    ("application/rtf", "rtf"),
    ("text/rtf", "rtf"),
    ("application/pdf", "pdf"),
    ("application/msword", "doc"),
    ("application/vnd.ms-excel", "xls"),
    ("application/vnd.ms-powerpoint", "ppt"),
    (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "docx",
    ),
    (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "xlsx",
    ),
    (
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "pptx",
    ),
    ("application/zip", "zip"),
    ("application/x-zip-compressed", "zip"),
    ("application/vnd.rar", "rar"),
    ("application/x-rar-compressed", "rar"),
    ("application/x-rar", "rar"),
    ("application/x-7z-compressed", "7z"),
    ("application/x-tar", "tar"),
    ("application/gzip", "gz"),
    ("application/x-gzip", "gz"),
    ("application/tlsrpt+gzip", "gz"),
    ("application/ms-tnef", "tnef"),
    ("application/vnd.ms-tnef", "tnef"),
    ("text/calendar", "ics"),
    ("application/ics", "ics"),
    ("text/vcard", "vcf"),
    ("text/x-vcard", "vcf"),
    ("application/pkcs7-signature", "p7s"),
    ("application/x-pkcs7-signature", "p7s"),
    ("application/pkcs7-mime", "p7m"),
    ("application/x-pkcs7-mime", "p7m"),
    ("application/pgp-signature", "sig"),
    ("application/pgp-encrypted", "asc"),
    ("application/pgp-keys", "asc"),
];

static BY_EXTENSION: LazyLock<HashMap<&'static str, FileKind>> = LazyLock::new(|| {
    let of = |&kind: &FileKind| {
        let extensions = kind.extensions().iter();
        extensions.map(move |&extension| (extension, kind))
    };
    FileKind::ALL.iter().flat_map(of).collect()
});

/// `extension` as the table has it, if it does.
pub(crate) fn known(extension: &str) -> Option<&'static str> {
    let (known, _) = BY_EXTENSION.get_key_value(extension)?;
    Some(known)
}

impl FileKind {
    /// The kind a name that ends with `extension` says, in lower case and
    /// without the dot.
    ///
    /// ```
    /// use tabellarius_mime::FileKind;
    ///
    /// assert_eq!(FileKind::of_extension("exe"), Some(FileKind::Program));
    /// assert_eq!(FileKind::of_extension("no-such-end"), None);
    /// ```
    pub fn of_extension(extension: &str) -> Option<Self> {
        BY_EXTENSION.get(extension).copied()
    }
}

/// The end a file of the declared type `media_type`/`media_subtype`, in lower
/// case, gets when it has no name. `None` for a type that says little, as
/// `application/octet-stream`.
///
/// ```
/// use tabellarius_mime::extension_of_type;
///
/// assert_eq!(extension_of_type("text", "html"), Some("html"));
/// assert_eq!(extension_of_type("application", "octet-stream"), None);
/// ```
pub fn extension_of_type(media_type: &str, media_subtype: &str) -> Option<&'static str> {
    let found = TYPES.iter().find(|(declared, _)| {
        let declared = declared.split_once('/');
        declared == Some((media_type, media_subtype))
    });
    if let Some((_, extension)) = found {
        return Some(extension);
    }
    match media_type {
        "image" => Some("png"),
        "audio" => Some("mp3"),
        "video" => Some("mp4"),
        "text" => Some("txt"),
        _ => None,
    }
}

/// What a system calls a file that a stranger calls `name`: its last component,
/// without the characters that show nothing or are controls, nor what is taken
/// off the end of a name: dots and white space, quotes, wildcards, what ends a
/// name in a header, and the name Windows has for the content of a file itself.
/// The marks this crate leaves for characters that were taken out of a name are
/// taken out of its end too. What is left ends with what decides how the file is
/// opened.
///
/// Whoever writes a file under a name of a message goes by this, and so does
/// [`extension`]: were there two rules, one would take for a text what the
/// other writes as a program.
///
/// ```
/// use tabellarius_mime::saved_name;
///
/// assert_eq!(saved_name("C:\\new\\setup.exe. . "), "setup.exe");
/// assert_eq!(saved_name("setup.exe::$DATA"), "setup.exe");
/// assert_eq!(saved_name("setup.e\u{200b}xe;"), "setup.exe");
/// assert_eq!(saved_name("notes.txt"), "notes.txt");
/// // Whoever renames a program so has it opened by nothing.
/// assert_eq!(saved_name("setup.exe_"), "setup.exe_");
/// assert_eq!(saved_name("..."), "");
/// ```
pub fn saved_name(name: &str) -> Cow<'_, str> {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if name.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
        return Cow::Borrowed(without_loose_end(name));
    }
    let is_there = |character: &char| !character.is_control() && !shows_nothing(*character);
    let shown: String = name.chars().filter(is_there).collect();
    let shown = without_loose_end(&shown);
    let (stem, end) = shown.split_at(shown.rfind(is_dot).unwrap_or(shown.len()));
    let end = end.replace(char::REPLACEMENT_CHARACTER, "");
    Cow::Owned(without_loose_end(&format!("{stem}{end}")).to_owned())
}

/// `name` without what follows what decides how the file is opened.
fn without_loose_end(name: &str) -> &str {
    /// What follows a name of Windows to say its content, which is what a
    /// name says alone.
    const CONTENT: &str = "::$data";
    let mut name = name;
    loop {
        name = name.trim_end_matches(|character: char| {
            // No underscore: that is how people have a file opened by nothing.
            matches!(
                character,
                '*' | '?' | ';' | ',' | char::REPLACEMENT_CHARACTER
            ) || is_dot(character)
                || is_quote(character)
                || character.is_whitespace()
        });
        let before = name.len().checked_sub(CONTENT.len());
        let Some((before, content)) = before.and_then(|at| name.split_at_checked(at)) else {
            return name;
        };
        if !content.eq_ignore_ascii_case(CONTENT) {
            return name;
        }
        name = before;
    }
}

/// A dot, or the wide one that programs without Unicode take for it.
fn is_dot(character: char) -> bool {
    matches!(character, '.' | '\u{ff0e}')
}

fn is_quote(character: char) -> bool {
    matches!(
        character,
        '"' | '\'' | '`' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}'
    )
}

/// The end of `name` that decides how the file is opened, in lower case: what
/// follows the last dot of the [name it is saved under](saved_name).
///
/// ```
/// use tabellarius_mime::extension;
///
/// assert_eq!(extension("invoice.pdf.EXE .").as_deref(), Some("exe"));
/// assert_eq!(extension("invoice\u{202e}fdp.exe").as_deref(), Some("exe"));
/// assert_eq!(extension("folder.d/README"), None);
/// ```
pub fn extension(name: &str) -> Option<String> {
    let name = saved_name(name);
    let (_, end) = name.rsplit_once(is_dot)?;
    Some(end.to_lowercase())
}

/// The [`extension`] of `name` when the table has it.
pub(crate) fn known_extension(name: &str) -> Option<&'static str> {
    known(&extension(name)?)
}

/// The known extension of what `name`, that of a compressed file, had before:
/// `exe` for `setup.exe.gz`.
pub(crate) fn compressed_extension(name: &str) -> Option<&'static str> {
    /// The ends a program that compresses one file adds to its name.
    const ADDED: &[&str] = &["gz", "bz2", "xz", "lz", "lzma", "zst", "z"];
    let last = extension(name)?;
    let name = saved_name(name);
    let (before, _) = name.rsplit_once(is_dot)?;
    ADDED
        .contains(&last.as_str())
        .then(|| held_extension(before))
        .flatten()
}

/// The [`known_extension`] of a file that is in another one, where the bytes do
/// not tell a program from what is called by an address: `www.example.com` and
/// `user@example.com` say nothing, and `invoice.pdf.com` does.
pub(crate) fn held_extension(name: &str) -> Option<&'static str> {
    let end = known_extension(name)?;
    if FileKind::of_extension(end) == Some(FileKind::OldProgram) {
        let name = saved_name(name);
        let (before, _) = name.rsplit_once(is_dot)?;
        let is_address = before.contains(|character| is_dot(character) || character == '@');
        // `invoice.pdf.com` is no address: it passes for an invoice.
        if is_address && known_extension(before).is_none() {
            return None;
        }
    }
    Some(end)
}

/// The known extensions of `name` for a reader that ends it before its end, at
/// any character that is neither a letter nor a digit.
pub(crate) fn cut_extensions(name: &str) -> impl Iterator<Item = &'static str> {
    // One dot after the other: what follows each, up to where it may be cut.
    name.split('.').skip(1).filter_map(|after| {
        let is_part = |character: char| character.is_alphanumeric() || character == '-';
        let end = after.find(|character| !is_part(character));
        known(&after[..end.unwrap_or(after.len())].to_lowercase())
    })
}

/// What a file is by its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// A program of Windows, Linux or macOS, or an old one of DOS.
    Executable,
    /// A package of the Windows Installer.
    Installer,
    /// A shortcut of Windows.
    WindowsShortcut,
    /// Compiled help of Windows, which runs what it holds.
    CompiledHelp,
    /// A cabinet of Windows.
    Cabinet,
    /// The image of a disk.
    DiskImage,
    /// A compound file: what Office wrote before 2007, and others.
    Compound,
    /// A document of OpenDocument in one text of XML.
    FlatDocument,
    /// A notebook of OneNote.
    Notebook,
    /// A page.
    Html,
    /// A drawing.
    Svg,
    /// Rich text.
    Rtf,
    /// PDF.
    Pdf,
    /// A zip, which the documents of today's office suites are too.
    Zip,
    /// RAR, version 5.
    Rar5,
    /// RAR, versions 1.5 to 4.
    Rar4,
    /// tar.
    Tar,
    /// One file compressed by gzip.
    Gzip,
    /// One file compressed otherwise.
    Compressed,
    /// An archive whose directory nobody reads without decompressing it, or
    /// that is not read here.
    ClosedArchive,
    /// The files of a message of Outlook (`winmail.dat`).
    Tnef,
    /// A picture.
    Picture,
    /// A sound or a film.
    Media,
}

impl Format {
    /// The kind of a file in this format. A document is a
    /// [`FileKind::Document`] here, whatever macros it has.
    pub const fn kind(self) -> FileKind {
        match self {
            Self::Executable
            | Self::Installer
            | Self::WindowsShortcut
            | Self::CompiledHelp
            | Self::Cabinet
            | Self::DiskImage => FileKind::Program,
            Self::Compound | Self::FlatDocument => FileKind::Document,
            Self::Notebook => FileKind::Shortcut,
            Self::Html => FileKind::Page,
            Self::Svg => FileKind::Drawing,
            Self::Rtf => FileKind::RichText,
            Self::Pdf => FileKind::Pdf,
            Self::Zip
            | Self::Rar5
            | Self::Rar4
            | Self::Tar
            | Self::Gzip
            | Self::Compressed
            | Self::ClosedArchive => FileKind::Archive,
            Self::Tnef => FileKind::OutlookFiles,
            Self::Picture => FileKind::Picture,
            Self::Media => FileKind::Media,
        }
    }

    /// Whether a file whose name says `kind` is usually in this format. Many
    /// kinds are a zip.
    ///
    /// ```
    /// use tabellarius_mime::{FileKind, Format};
    ///
    /// assert!(Format::Zip.is_usual_for(FileKind::Document));
    /// assert!(!Format::Zip.is_usual_for(FileKind::Picture));
    /// ```
    pub fn is_usual_for(self, kind: FileKind) -> bool {
        self.kind() == kind
            || match self {
                Self::Zip => matches!(
                    kind,
                    FileKind::Program
                        | FileKind::Document
                        | FileKind::MacroDocument
                        | FileKind::Shortcut
                        | FileKind::Script
                ),
                Self::Compound => matches!(kind, FileKind::MacroDocument | FileKind::Program),
                Self::Gzip => kind == FileKind::Drawing,
                // Sources and saved pages are texts as well.
                Self::Html | Self::Svg => matches!(kind, FileKind::Text | FileKind::Page),
                Self::FlatDocument => kind == FileKind::Text,
                Self::Cabinet => kind == FileKind::Shortcut,
                _ => false,
            }
    }
}

/// Where the format of an ISO 9660 or a UDF image stands: after 16 sectors.
const ISO_AT: usize = 0x8001;

/// The bytes of the start of a file that say what it is.
pub(crate) const HEAD_BYTES: usize = ISO_AT + 5;

/// What the file that starts with `head` is, or all of it when it is shorter
/// than [`HEAD_BYTES`]. `MZ` alone, two letters any text may start with, says
/// nothing: see [`is_program`].
pub(crate) fn format_of(head: &[u8]) -> Option<Format> {
    const STARTS: &[(&[u8], Format)] = &[
        (b"\x7fELF", Format::Executable),
        (b"\xfe\xed\xfa\xce", Format::Executable),
        (b"\xfe\xed\xfa\xcf", Format::Executable),
        (b"\xce\xfa\xed\xfe", Format::Executable),
        (b"\xcf\xfa\xed\xfe", Format::Executable),
        // Programs for several processors of macOS, and classes of Java.
        (b"\xca\xfe\xba\xbe", Format::Executable),
        (
            b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F",
            Format::WindowsShortcut,
        ),
        (b"ITSF", Format::CompiledHelp),
        (b"MSCF", Format::Cabinet),
        (b"vhdxfile", Format::DiskImage),
        (b"conectix", Format::DiskImage),
        (super::compound::START, Format::Compound),
        (
            b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3",
            Format::Notebook,
        ),
        (b"{\\rt", Format::Rtf),
        (b"PK\x03\x04", Format::Zip),
        (b"PK\x05\x06", Format::Zip),
        (super::rar::START_5, Format::Rar5),
        (super::rar::START_4, Format::Rar4),
        (b"RE~^", Format::ClosedArchive),
        (b"7z\xbc\xaf\x27\x1c", Format::ClosedArchive),
        (b"MSWIM\0\0\0", Format::ClosedArchive),
        (b"\x1f\x8b\x08", Format::Gzip),
        (b"\xfd7zXZ\0", Format::Compressed),
        (b"\x28\xb5\x2f\xfd", Format::Compressed),
        (b"\x1f\x9d", Format::Compressed),
        (b"LZIP", Format::Compressed),
        (super::tnef::START, Format::Tnef),
        (b"\x89PNG\r\n\x1a\n", Format::Picture),
        (b"\xff\xd8\xff", Format::Picture),
        (b"GIF87a", Format::Picture),
        (b"GIF89a", Format::Picture),
        (b"II*\0", Format::Picture),
        (b"MM\0*", Format::Picture),
        (b"8BPS", Format::Picture),
        (b"ID3", Format::Media),
        (b"OggS", Format::Media),
        (b"fLaC", Format::Media),
        (b"\x1a\x45\xdf\xa3", Format::Media),
    ];
    let starts = STARTS.iter().find(|(start, _)| head.starts_with(start));
    if let Some(&(_, format)) = starts {
        return Some(format);
    }
    let at = |place: usize, bytes: &[u8]| head.get(place..).is_some_and(|r| r.starts_with(bytes));
    if [&b"CD001"[..], b"BEA01", b"NSR02", b"NSR03"]
        .iter()
        .any(|mark| at(ISO_AT, mark))
    {
        return Some(Format::DiskImage);
    }
    if at(0, b"RIFF") {
        let is_picture = at(8, b"WEBP");
        return Some(if is_picture {
            Format::Picture
        } else {
            Format::Media
        });
    }
    if at(4, b"ftyp") {
        let brands: [&[u8]; 5] = [b"hei", b"hev", b"mif1", b"msf1", b"avi"];
        let is_picture = brands.iter().any(|brand| at(8, brand));
        return Some(if is_picture {
            Format::Picture
        } else {
            Format::Media
        });
    }
    if at(0, b"BZh") && at(4, b"1AY&SY") {
        return Some(Format::Compressed);
    }
    if at(7, b"**ACE**") || (at(2, b"-lh") && at(6, b"-")) {
        return Some(Format::ClosedArchive);
    }
    if super::tar::is_header(head) {
        return Some(Format::Tar);
    }
    // Readers of PDF look for its start among the first bytes.
    let start = &head[..head.len().min(1024)];
    if start.windows(5).any(|bytes| bytes == b"%PDF-") {
        return Some(Format::Pdf);
    }
    markup(head)
}

/// Whether the file that starts with `MZ` goes on as a program, by the
/// signature `at_new` found where the header points to.
pub(crate) fn is_program(at_new: &[u8]) -> bool {
    at_new.starts_with(b"PE\0\0")
        || [b"NE", b"LE", b"LX"]
            .iter()
            .any(|new| at_new.starts_with(*new))
}

/// The page, the drawing or the flat document that `head` starts, in UTF-8 or
/// in UTF-16.
fn markup(head: &[u8]) -> Option<Format> {
    /// What browsers take for the start of a page (the MIME sniffing standard
    /// of the WHATWG, section 7.1), but for the tags a mail or a source may
    /// start with too.
    const PAGES: &[&str] = &[
        "<!doctype html",
        "<html",
        "<head",
        "<script",
        "<iframe",
        "<style",
        "<body",
        "<title",
        "<meta",
    ];
    const READ: usize = 4096;
    let text: Vec<u8> = head[..head.len().min(READ)]
        .iter()
        .filter(|byte| !matches!(byte, 0 | 0xef | 0xbb | 0xbf | 0xfe | 0xff))
        .map(u8::to_ascii_lowercase)
        .collect();
    let mut rest = text.trim_ascii_start();
    // What may stand before the first tag.
    loop {
        let end: &[u8] = if rest.starts_with(b"<!--") {
            b"-->"
        } else if rest.starts_with(b"<?") {
            b"?>"
        } else if rest.starts_with(b"<!doctype svg") {
            return Some(Format::Svg);
        } else {
            break;
        };
        let at = rest.windows(end.len()).position(|bytes| bytes == end)?;
        rest = rest[at + end.len()..].trim_ascii_start();
    }
    // Its name may have a prefix.
    let is_part = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
    let name = rest.strip_prefix(b"<").unwrap_or_default();
    let prefix = name.iter().take_while(|byte| is_part(byte)).count();
    if name.starts_with(b"svg") || name[prefix..].starts_with(b":svg") {
        return Some(Format::Svg);
    }
    if rest.starts_with(b"<office:document") {
        return Some(Format::FlatDocument);
    }
    let is_page = PAGES.iter().any(|tag| rest.starts_with(tag.as_bytes()));
    is_page.then_some(Format::Html)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_extension_is_of_one_kind_and_written_as_it_is_looked_up() {
        let all = FileKind::ALL.iter().flat_map(|kind| kind.extensions());
        assert_eq!(all.clone().count(), BY_EXTENSION.len());
        for known in all {
            assert_eq!(extension(&format!("a.{known}")).as_deref(), Some(*known));
        }
        for (declared, known) in TYPES {
            assert!(FileKind::of_extension(known).is_some(), "{known}");
            assert_eq!(*declared, declared.to_lowercase());
        }
    }

    #[test]
    fn what_decides_how_a_file_is_opened_is_the_end_of_its_name() {
        for (name, end) in [
            ("a.exe", Some("exe")),
            ("a.pdf.ExE", Some("exe")),
            ("a.exe...", Some("exe")),
            ("a.exe \u{a0}\u{3000}. ", Some("exe")),
            ("a.exe\u{200b}\u{202e}\0", Some("exe")),
            ("a.e\u{200b}xe", Some("exe")),
            ("a.exe\u{fffd}", Some("exe")),
            ("a.exe.\u{fffd}", Some("exe")),
            ("a.exe.\u{200b} ", Some("exe")),
            ("a.exe\u{ff0e}", Some("exe")),
            ("a\u{ff0e}exe", Some("exe")),
            ("a.exe::$DATA", Some("exe")),
            ("a.exe\\readme", None),
            ("readme\\a.exe", Some("exe")),
            ("a.exe::$Data. ", Some("exe")),
            ("a.exe:other", Some("exe:other")),
            ("'a.exe'", Some("exe")),
            ("a.exe\" ", Some("exe")),
            ("a.exe\u{201d}", Some("exe")),
            ("a.exe?", Some("exe")),
            ("a.exe*", Some("exe")),
            ("a.exe;", Some("exe")),
            ("a.exe, ", Some("exe")),
            ("report.pdf;", Some("pdf")),
            // Nothing opens it, and people name a file so to have it so.
            ("a.exe_", Some("exe_")),
            ("a.exe;1", Some("exe;1")),
            ("a.js::$DA\u{200b}TA", Some("js")),
            ("\u{e9}\u{e9}\u{e9}\u{e9}", None),
            ("a\u{202e}fdp.exe", Some("exe")),
            ("a.pdf                                   .exe", Some("exe")),
            (".exe", Some("exe")),
            ("dir.exe/notes", None),
            ("dir.exe\\notes.txt", Some("txt")),
            ("exe", None),
            ("", None),
            ("...", None),
        ] {
            assert_eq!(extension(name).as_deref(), end, "{name:?}");
        }
        assert_eq!(compressed_extension("a.exe.gz"), Some("exe"));
        assert_eq!(compressed_extension("a.exe.GZ. "), Some("exe"));
        assert_eq!(compressed_extension("a.gz"), None);
        assert_eq!(compressed_extension("a.exe.zip"), None);
        assert_eq!(compressed_extension("www.example.com.gz"), None);
        assert_eq!(compressed_extension("photo.jpg.com.gz"), Some("com"));
        for (name, end) in [
            ("format.com", Some("com")),
            ("dos/FORMAT.COM", Some("com")),
            ("www.example.com", None),
            ("mail/user@example.com", None),
            ("v1.2/format.com", Some("com")),
            ("invoice.pdf.com", Some("com")),
            ("setup.exe.com", Some("com")),
            ("invoice.2026.com", None),
            ("www.example.exe", Some("exe")),
        ] {
            assert_eq!(held_extension(name), end, "{name}");
        }
    }

    #[test]
    fn a_name_is_cut_at_what_is_no_letter() {
        let cut = |name| cut_extensions(name).collect::<Vec<_>>();
        assert_eq!(cut("a.exe(x).txt"), ["exe", "txt"]);
        assert_eq!(cut("a.exe b"), ["exe"]);
        assert_eq!(cut("a.exec b.executable"), Vec::<&str>::new());
        assert_eq!(cut("a.settingcontent-ms;b"), ["settingcontent-ms"]);
    }

    #[test]
    fn a_page_is_known_by_its_first_tag() {
        for (text, format) in [
            ("\u{feff} \r\n<!DOCTYPE HTML>", Some(Format::Html)),
            ("<?xml version='1.0'?><!-- x --> <html>", Some(Format::Html)),
            ("<script>", Some(Format::Html)),
            ("<?xml?><svg xmlns='x'>", Some(Format::Svg)),
            ("<!DOCTYPE svg PUBLIC", Some(Format::Svg)),
            ("<s:svg xmlns:s='x'>", Some(Format::Svg)),
            ("<s:other>", None),
            (
                "<?xml version='1.0'?>\n<office:document xmlns:office='x'>",
                Some(Format::FlatDocument),
            ),
            ("<?xml version='1.0'?><feedback>", None),
            ("<!-- never closed <html>", None),
            ("Hello <html>", None),
            ("MZ is how this text starts", None),
            ("", None),
        ] {
            assert_eq!(format_of(text.as_bytes()), format, "{text}");
            let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert_eq!(format_of(&wide), format, "{text} in UTF-16");
        }
    }
}
