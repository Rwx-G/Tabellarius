use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::time::Duration;

use super::reader::PIECE;
use super::*;
use crate::choice::Choice;
use crate::message::TransferEncoding;

#[path = "../../tests/support/files.rs"]
mod files;
#[path = "../../tests/support/looks.rs"]
mod looks;
#[expect(dead_code, reason = "the tests of the messages use the rest")]
#[path = "../../tests/support/shapes.rs"]
mod shapes;

use looks::Looks;

use files::{Zipped, zip, zip_body, zip_end, zip_of, zipped};

fn examined(bytes: &[u8], expected: &[&str]) -> Examined {
    examine(&mut FileReader::plain(bytes), expected).expect("not stopped")
}

fn names(found: &Examined) -> String {
    found.names.iter().copied().collect::<Vec<_>>().join(" ")
}

/// A file a tool wrote, of `tests/files`.
fn written(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/files")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

#[test]
fn what_the_tools_write_is_read() {
    let end = |name: &str| extension(name).expect("an extension");
    for (name, format, expected, is_locked) in [
        ("python.zip", Format::Zip, "exe js txt", false),
        ("python-stream.zip", Format::Zip, "exe js txt", false),
        ("windows.zip", Format::Zip, "exe js txt", false),
        ("winrar.zip", Format::Zip, "exe js txt", false),
        ("winrar-locked.zip", Format::Zip, "txt", true),
        ("rar5.rar", Format::Rar5, "exe js txt", false),
        ("rar5-locked.rar", Format::Rar5, "txt", true),
        ("rar5-hidden.rar", Format::Rar5, "", true),
        ("gnu.tar", Format::Tar, "bat exe js txt", false),
        ("pax.tar", Format::Tar, "bat exe js txt", false),
        ("ustar.tar", Format::Tar, "exe js txt", false),
        ("named.gz", Format::Gzip, "exe", false),
    ] {
        let bytes = written(name);
        for ends in [&[&*end(name)][..], &[]] {
            let found = examined(&bytes, ends);
            assert_eq!(found.format, Some(format), "{name}");
            assert_eq!(names(&found), expected, "{name}");
            assert_eq!(found.is_locked, is_locked, "{name}");
            assert!(!found.is_unread, "{name}");
        }
        // Cut anywhere, it is never whole.
        for length in 0..bytes.len() {
            let found = examined(&bytes[..length], &[&*end(name)]);
            // Without its end, a tar is one to its tools too.
            let is_shorter = format == Format::Tar && length % 512 == 0;
            let zeros = bytes[length..].iter().all(|&byte| byte == 0);
            let is_said = found.is_unread || found.is_locked || length == 0;
            assert!(
                is_said || zeros || is_shorter || name == "named.gz",
                "{name} {length}"
            );
        }
    }
    // The name of the file says what a gzip without a name holds, or nobody.
    let nameless = written("nameless.gz");
    assert!(!examined(&nameless, &["gz", "xml"]).is_unread);
    assert!(examined(&nameless, &["gz"]).is_unread);
}

#[test]
fn a_file_is_what_its_bytes_say() {
    let long = |mark: &[u8]| [&vec![0; 0x8001][..], mark, b"rest"].concat();
    let msi = [
        0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ];
    for (bytes, format) in [
        (files::program(), Some(Format::Executable)),
        (b"\x7fELF\x02\x01".to_vec(), Some(Format::Executable)),
        (b"\xcf\xfa\xed\xfe".to_vec(), Some(Format::Executable)),
        (b"MZ, a text that starts so".to_vec(), None),
        (b"MSCF\0\0".to_vec(), Some(Format::Cabinet)),
        (long(b"CD001"), Some(Format::DiskImage)),
        (long(b"CD002"), None),
        (
            files::compound(&[("Root Entry", 5)], msi),
            Some(Format::Installer),
        ),
        (
            files::compound(files::OLD_DOCUMENT, [0; 16]),
            Some(Format::Compound),
        ),
        (b"%PDF-1.7".to_vec(), Some(Format::Pdf)),
        (b"\r\n junk %PDF-1.7".to_vec(), Some(Format::Pdf)),
        (b"RIFF\0\0\0\0WEBPVP8 ".to_vec(), Some(Format::Picture)),
        (b"RIFF\0\0\0\0WAVE".to_vec(), Some(Format::Media)),
        (b"\0\0\0\x18ftypheic".to_vec(), Some(Format::Picture)),
        (b"\0\0\0\x18ftypisom".to_vec(), Some(Format::Media)),
        (b"BEGIN:VCALENDAR\r\n".to_vec(), None),
        (b"".to_vec(), None),
    ] {
        let found = examined(&bytes, &[]);
        assert_eq!(found.format, format, "{:?}", &bytes[..bytes.len().min(20)]);
        assert!(!found.is_unread && !found.is_locked && !found.has_macros);
    }
}

#[test]
fn macros_are_found_and_documents_without_them_let_be() {
    let old = |more: &[(&str, u8)]| files::compound(&[files::OLD_DOCUMENT, more].concat(), [0; 16]);
    let show = |atom: &[u8]| {
        let mut show = old(&[("PowerPoint Document", 2)]);
        // On both sides of the end of a piece.
        show.resize(PIECE - 9, 0);
        [&show, atom].concat()
    };
    let says = |has: u8| {
        let headers = b"\x1f\0\xff\x03\x14\0\0\0\x02\0\0\x04\x0c\0\0\0";
        [&headers[..], &[9, 0, 0, 0, has, 0, 0, 0, 2, 0, 0, 0]].concat()
    };
    for (bytes, has_macros) in [
        (old(&[]), false),
        (old(&[("Macros", 1), ("VBA", 1), ("_VBA_PROJECT", 2)]), true),
        (old(&[("_VBA_PROJECT_CUR", 1), ("VBA", 1)]), true),
        // The folder of a project, and no project in it.
        (old(&[("_VBA_PROJECT_CUR", 1)]), false),
        // An entry that is not in use.
        (old(&[("_VBA_PROJECT", 0)]), false),
        (show(&says(1)), true),
        (show(&says(0)), false),
        (files::office(&[]), false),
        (files::office(&["word/media/image1.png"]), false),
        (files::office(&["word/vbaProject.bin"]), true),
        (files::office(&["xl\\VBAPROJECT.BIN"]), true),
        (files::office(&["xl/macrosheets/sheet1.xml"]), true),
    ] {
        let found = examined(&bytes, &["doc"]);
        assert_eq!(found.has_macros, has_macros);
        assert!(!found.is_unread && !found.is_locked);
    }
    assert!(examined(&files::office(&[]), &[]).is_office_zip);
    let locked = old(&[("EncryptionInfo", 2), ("EncryptedPackage", 2)]);
    assert!(examined(&locked, &["docx"]).is_locked);
    let message = old(&[("__attach_version1.0_#00000000", 1)]);
    assert!(examined(&message, &["msg"]).is_unread);
}

/// The names of all the forms an archive may be read in.
#[test]
fn a_zip_that_may_be_read_in_two_ways_is_unread_with_all_its_names() {
    let two_names = Zipped {
        local_name: b"setup.exe".to_vec(),
        ..zipped("notes.txt")
    };
    let hello = zip_of(&["notes.txt"]);
    let evil = zip_of(&["setup.exe"]);
    let with_comment = |inner: &[u8]| {
        let (mut bytes, start) = zip_body(&[zipped("notes.txt")]);
        let end = zip_end(1, bytes.len() - start, start, inner);
        bytes.extend(end);
        bytes
    };
    let hidden = {
        // A file in no directory, before the one that is, and after it.
        let (first, _) = zip_body(&[zipped("setup.exe")]);
        let first = &first[..30 + "setup.exe".len() + b"content".len()];
        let (body, start) = zip_body(&[zipped("notes.txt")]);
        let (files, directory) = body.split_at(start);
        let end = zip_end(1, directory.len(), start, b"");
        [
            [first, files, directory, &end].concat(),
            [files, first, directory, &end].concat(),
        ]
    };
    let [before, after] = hidden;
    let other_place = {
        // The directory the end points to, and the one that stands before it.
        let (mut bytes, start) = zip_body(&[zipped("setup.exe")]);
        let size = bytes.len() - start;
        let mut entry = zip_body(&[zipped("notes.txt")]).0;
        entry.drain(..30 + "notes.txt".len() + b"content".len());
        bytes.extend(entry);
        let end = zip_end(1, size, start, b"");
        bytes.extend(end);
        bytes
    };
    for (what, bytes, expected) in [
        ("two names", zip(&[two_names]), "exe txt"),
        // The comment holds an archive, which ends where the file does.
        ("a zip in the comment", with_comment(&evil), "exe txt"),
        ("one after the other", [&*evil, &hello].concat(), "exe txt"),
        ("in no directory", before, "exe txt"),
        ("in no directory, after", after, "exe txt"),
        ("two directories", other_place, "exe txt"),
        ("bytes after it", [&*evil, b"xx"].concat(), "exe"),
        (
            "no end",
            zip_body(&[zipped("setup.exe"), zipped("notes.txt")]).0,
            "exe txt",
        ),
        (
            "a wrong count",
            {
                let (mut bytes, start) = zip_body(&[zipped("setup.exe")]);
                let end = zip_end(0, bytes.len() - start, start, b"");
                bytes.extend(end);
                bytes
            },
            "exe",
        ),
    ] {
        let found = examined(&bytes, &["zip"]);
        assert!(found.is_unread, "{what}");
        assert_eq!(names(&found), expected, "{what}");
    }
}

/// An end that leads nowhere does not hide the one that counts, whatever the
/// order they stand in and however many they are.
#[test]
fn a_wrong_end_of_a_zip_does_not_hide_its_files() {
    let evil = zip_of(&["setup.exe"]);
    let (files, end) = evil.split_at(evil.len() - 22);
    let field = |at: usize, value: u8| {
        let mut end = end.to_vec();
        end[at] = value;
        [files, &end].concat()
    };
    let wrong = |after: usize| zip_end(3, 7, 9, &vec![0; after])[..22].to_vec();
    let many = |count: usize| {
        (1..=count)
            .rev()
            .map(|left| wrong(left * 22))
            .collect::<Vec<_>>()
    };
    let commented = {
        let mut end = end.to_vec();
        end[20] = 22;
        [files, &end, &wrong(5)].concat()
    };
    for (what, bytes) in [
        ("one before", [files, &many(1).concat(), end].concat()),
        ("nine before", [files, &many(9).concat(), end].concat()),
        ("one in the comment", commented),
        ("nine in the comment", {
            let mut end = end.to_vec();
            end[20] = 9 * 22;
            [files, &end, &many(9).concat()].concat()
        }),
        ("a disk", field(4, 1)),
        ("a size too large", field(14, 1)),
        ("a size too small", field(12, 1)),
        ("a place too far", field(18, 1)),
        ("a place too near", field(16, 1)),
    ] {
        let found = examined(&bytes, &["zip"]);
        assert_eq!(names(&found), "exe", "{what}");
        assert!(found.is_unread, "{what}");
    }
}

/// Tools look for a zip by its end, whatever the file starts with.
#[test]
fn a_zip_behind_another_archive_is_read_too() {
    let zip = zip_of(&["setup.exe"]);
    let rar4 = files::rar4(&[files::rar4_file(b"notes.txt", 0, b"text")]);
    for (what, first, expected) in [
        (
            "a tar",
            files::tar(&[files::tar_file("notes.txt", b"text")]),
            "exe txt",
        ),
        ("a tar of a tool", written("ustar.tar"), "exe js txt"),
        ("a RAR 4", rar4, "exe txt"),
        ("a RAR 5", written("rar5.rar"), "exe js txt"),
        (
            "a gzip",
            b"\x1f\x8b\x08\x08\0\0\0\0\0\xffnotes.txt\0-".to_vec(),
            "exe txt",
        ),
        ("a 7z", b"7z\xbc\xaf\x27\x1c\0\x04".to_vec(), "exe"),
        ("a bzip2", b"BZh91AY&SY".to_vec(), "exe"),
        (
            "a winmail.dat",
            files::tnef("A.TXT", "a.txt", b"-"),
            "exe txt",
        ),
    ] {
        let both = [first, zip.clone()].concat();
        for ends in [&[][..], &["zip"], &["tar"]] {
            let found = examined(&both, ends);
            assert_eq!(names(&found), expected, "{what} {ends:?}");
            assert!(found.is_unread, "{what} {ends:?}");
        }
    }
    // Named as a zip, it is opened as one with bytes after it too.
    let more = [
        &files::tar(&[files::tar_file("a.txt", b"")])[..],
        &zip,
        b"xx",
    ]
    .concat();
    assert_eq!(names(&examined(&more, &["zip"])), "exe txt");
    // One an archive holds is its own.
    let zipped = files::tar(&[files::tar_file("files.zip", &zip)]);
    let rar = files::rar4(&[files::rar4_file(b"files.zip", 0, &zip)]);
    for (bytes, end) in [(zipped, "tar"), (rar, "rar")] {
        let found = examined(&bytes, &[end]);
        assert_eq!((names(&found).as_str(), found.is_unread), ("zip", false));
    }
}

/// The end of a zip that a tool takes by its comment, though another one comes
/// after it, and the other way round.
#[test]
fn each_end_a_tool_may_take_is_read() {
    let (mut bytes, start) = zip_body(&[zipped("setup.exe")]);
    let size = bytes.len() - start;
    // Its comment ends with the file, and holds the end of nothing.
    let nothing = zip_end(0, 0, 0, b"more");
    let nothing = &nothing[..nothing.len() - 2];
    let end = zip_end(1, size, start, nothing);
    bytes.extend(end);
    let found = examined(&bytes, &["zip"]);
    assert_eq!((names(&found).as_str(), found.is_unread), ("exe", true));
    // Files that are read as they come alone would not say it: the header
    // before the file has another name.
    let file = Zipped {
        local_name: b"notes.txt".to_vec(),
        ..zipped("setup.exe")
    };
    let (mut bytes, start) = zip_body(&[file]);
    let size = bytes.len() - start;
    bytes.extend(zip_end(1, size, start, nothing));
    assert_eq!(names(&examined(&bytes, &["zip"])), "exe txt");
}

/// One that stands between two files of the directory, and in it nowhere.
#[test]
fn a_file_no_directory_has_is_found_between_two() {
    let first = |name: &str| {
        let (bytes, start) = zip_body(&[zipped(name)]);
        bytes[..start].to_vec()
    };
    let (body, start) = zip_body(&[zipped("a.txt"), zipped("b.txt")]);
    let (files_of, directory) = body.split_at(start);
    let hidden = first("setup.exe");
    let (one, two) = files_of.split_at(start / 2);
    let mut directory = directory.to_vec();
    let second = directory.len() / 2;
    let place = u32::try_from(one.len() + hidden.len()).expect("small");
    directory[second + 42..second + 46].copy_from_slice(&place.to_le_bytes());
    let files_of = [one, &hidden, two].concat();
    let end = zip_end(2, directory.len(), files_of.len(), b"");
    let bytes = [files_of, directory, end].concat();
    let found = examined(&bytes, &["zip"]);
    assert_eq!((names(&found).as_str(), found.is_unread), ("exe txt", true));
}

/// The attributes before an entry say more than its header.
#[test]
fn a_tar_is_read_by_the_attributes_of_its_entries() {
    use files::{tar, tar_attributes, tar_entry, tar_file};
    let hidden = tar_file("setup.exe", b"content");
    let attributes = |size: String, path: &str| {
        let size = format!("size={size}");
        tar_attributes(&["mtime=1700000000.5", &size, &format!("path={path}")])
    };
    for (what, entries, expected, is_unread) in [
        (
            "an honest one",
            vec![
                attributes("4".to_owned(), "long.md"),
                tar_file("a.txt", b"text"),
            ],
            "md txt",
            false,
        ),
        (
            "a size of none, and an entry in the data",
            vec![tar_attributes(&["size=0"]), tar_file("a.txt", &hidden)],
            "exe txt",
            true,
        ),
        (
            "a size the header has not",
            vec![
                tar_attributes(&[&format!("size={}", hidden.len())]),
                tar_entry("a.txt", b'0', 0, &hidden),
                tar_file("b.md", b""),
            ],
            "md txt",
            true,
        ),
        (
            "a size for all",
            vec![
                tar_entry("all", b'g', 9, b"9 size=0\n"),
                tar_file("a.txt", b""),
            ],
            "txt",
            true,
        ),
        (
            "two sizes in one list",
            vec![
                tar_attributes(&["size=0", "size=7"]),
                tar_file("a.txt", b"content"),
            ],
            "txt",
            true,
        ),
        (
            "one size twice",
            vec![
                tar_attributes(&["size=7", "size=7"]),
                tar_file("a.txt", b"content"),
            ],
            "txt",
            false,
        ),
        (
            "a name of a file with holes",
            vec![
                tar_attributes(&["GNU.sparse.name=setup.exe"]),
                tar_file("a.txt", b""),
            ],
            "exe txt",
            false,
        ),
        (
            "a name in two lines",
            vec![
                tar_attributes(&["path=notes\nsetup.exe"]),
                tar_file("a.txt", b""),
            ],
            "exe txt",
            true,
        ),
        (
            "a line in another record",
            vec![
                tar_attributes(&["comment=a\n18 path=setup.exe"]),
                tar_file("a.txt", b""),
            ],
            "txt",
            false,
        ),
        (
            "a length that is wrong",
            vec![
                tar_entry("all", b'x', 18, b"90 path=setup.exe\n"),
                tar_file("a.txt", b""),
            ],
            "exe txt",
            true,
        ),
        (
            "a folder with a size",
            vec![tar_entry("folder", b'5', 512, b""), hidden.clone()],
            "exe",
            false,
        ),
    ] {
        let found = examined(&tar(&entries), &["tar"]);
        assert_eq!(
            (names(&found).as_str(), found.is_unread),
            (expected, is_unread),
            "{what}"
        );
    }
}

#[test]
fn a_header_of_rar_5_whose_sum_is_wrong_is_read_and_said() {
    let mut bytes = written("rar5.rar");
    // The first byte of the sum of the first header.
    bytes[8] ^= 1;
    let found = examined(&bytes, &["rar"]);
    assert_eq!(
        (names(&found).as_str(), found.is_unread),
        ("exe js txt", true)
    );
}

/// GNU tar goes on after both.
#[test]
fn a_damaged_tar_is_read_to_its_end() {
    let tar = written("ustar.tar");
    for first in [[0; 512], [b'x'; 512]] {
        let bytes = [&tar[..1024], &first, &tar[1024..]].concat();
        let found = examined(&bytes, &["tar"]);
        assert_eq!(
            (names(&found).as_str(), found.is_unread),
            ("exe js txt", true)
        );
    }
}

#[test]
fn an_honest_zip_is_read_whole_however_it_was_made() {
    let nested = Zipped {
        content: zip_of(&["setup.exe"]),
        ..zipped("sources.zip")
    };
    let behind = [&b"#!/bin/sh\n"[..], &zip_of(&["notes.txt"])].concat();
    let sources = zip_of(&["site/index.html", "site/app.js", "site/", "site/a.css"]);
    for (bytes, expected) in [
        (zip(&[nested]), "zip"),
        (sources, "css html js"),
        (zip(&[]), ""),
        (zip_of(&["folder.exe/"]), ""),
        (zip_of(&["setup.exe\0.txt"]), "exe txt"),
    ] {
        let found = examined(&bytes, &["zip"]);
        assert_eq!(names(&found), expected);
        assert!(!found.is_unread && !found.is_locked, "{expected}");
    }
    // Behind other bytes: tools open it, and who goes by the start does not.
    let found = examined(&behind, &["zip"]);
    assert_eq!((names(&found).as_str(), found.is_unread), ("txt", true));
    // Whatever the file is called, when its start says nothing.
    let found = examined(&behind, &["dat"]);
    assert_eq!((names(&found).as_str(), found.is_unread), ("txt", true));
    // An old document may hold a new one, and is not an archive for it.
    let document = files::compound(files::OLD_DOCUMENT, [0; 16]);
    let holds = [document, zip_of(&["setup.exe"])].concat();
    let found = examined(&holds, &["doc"]);
    assert_eq!((names(&found).as_str(), found.is_unread), ("", false));
    // A picture is not looked at to its end.
    let picture = [&b"\x89PNG\r\n\x1a\n"[..], &zip_of(&["setup.exe"])].concat();
    assert_eq!(names(&examined(&picture, &["png"])), "");
    assert_eq!(names(&examined(&picture, &["zip"])), "exe");
}

#[test]
fn a_zip_says_what_is_encrypted_and_what_else_a_file_is_called() {
    for flags in [1, 1 << 6, 1 << 13] {
        let file = Zipped {
            flags,
            ..zipped("notes.txt")
        };
        assert!(examined(&zip(&[file]), &[]).is_locked, "{flags}");
    }
    let mut extra = vec![0x75, 0x70, 14, 0, 1, 0, 0, 0, 0];
    extra.extend_from_slice(b"setup.exe");
    let file = Zipped {
        extra,
        ..zipped("notes.txt")
    };
    assert_eq!(names(&examined(&zip(&[file]), &[])), "exe txt");
}

#[test]
fn an_archive_that_is_none_is_unread() {
    for name in ["zip", "rar", "7z", "tar", "arj"] {
        assert!(examined(b"a text", &[name]).is_unread, "{name}");
        assert!(!examined(b"", &[name]).is_unread, "{name}");
    }
    assert!(examined(b"7z\xbc\xaf\x27\x1c\0\x04", &[]).is_unread);
    assert!(!examined(b"a text", &["txt"]).is_unread);
    assert!(!examined(b"a text", &["doc"]).is_unread);
}

#[test]
fn rar_4_is_read_as_its_tools_do() {
    let plain = |name: &str| files::rar4_file(name.as_bytes(), 0, b"content");
    let wide = files::rar4_file(b"?.exe\0\x04\x40\x10.tx\x00t", 0x200, b"");
    let folder = files::rar4_file(b"folder.exe", 0xe0, b"");
    for (bytes, expected, is_locked, is_unread) in [
        (
            files::rar4(&[plain("a.exe"), plain("b.txt")]),
            "exe txt",
            false,
            false,
        ),
        (files::rar4(&[folder, plain("b.txt")]), "txt", false, false),
        (files::rar4(&[wide]), "exe txt", false, false),
        (
            files::rar4(&[files::rar4_file(b"a.txt", 4, b"content")]),
            "txt",
            true,
            false,
        ),
        // Names and all.
        (
            [
                files::RAR4_START,
                &files::rar4_block(0x73, 0x80, &[0; 6], b""),
                b"what nobody reads",
            ]
            .concat(),
            "",
            true,
            false,
        ),
        // A sum that is wrong.
        (
            {
                let mut bytes = files::rar4(&[plain("a.exe")]);
                bytes[files::RAR4_START.len()] ^= 1;
                bytes
            },
            "exe",
            false,
            true,
        ),
    ] {
        let found = examined(&bytes, &["rar"]);
        assert_eq!(names(&found), expected);
        assert_eq!((found.is_locked, found.is_unread), (is_locked, is_unread));
    }
    let whole = files::rar4(&[plain("a.exe")]);
    let cut = &whole[..whole.len() - 10];
    assert!(examined(cut, &["rar"]).is_unread);
}

#[test]
fn the_files_of_a_message_of_outlook_are_named() {
    let bytes = files::tnef("INVOIC~1.DOC", "invoice of may.docm", b"content");
    let found = examined(&bytes, &["dat"]);
    assert_eq!(found.format, Some(Format::Tnef));
    assert_eq!(names(&found), "doc docm");
    assert!(!found.is_unread);
    let found = examined(&files::tnef("A.TXT", "a.txt", &files::program()), &[]);
    assert_eq!(
        found.formats.into_iter().collect::<Vec<_>>(),
        [Format::Executable]
    );
    for length in 7..bytes.len() {
        let found = examined(&bytes[..length], &[]);
        // An attribute may end anywhere another could begin.
        assert!(found.is_unread || names(&found) != "doc docm", "{length}");
    }
}

/// A message that is a file of a message is read, and one in that is not.
#[test]
fn a_message_in_a_message_of_outlook_is_read_once() {
    let inner = files::tnef("SETUP.EXE", "setup.exe", b"-");
    let once = files::tnef_holding(&inner);
    let twice = files::tnef_holding(&once);
    let as_a_file = files::tnef("A.DAT", "a.dat", &inner);
    for (bytes, expected, is_unread) in [
        (&once, "exe", false),
        (&as_a_file, "exe", false),
        (&twice, "", true),
        (
            &files::tnef_holding(b"an object of another program"),
            "",
            true,
        ),
        (&files::tnef_holding(&inner[..inner.len() - 1]), "exe", true),
    ] {
        let found = examined(bytes, &[]);
        assert_eq!(
            (names(&found).as_str(), found.is_unread),
            (expected, is_unread)
        );
    }
}

#[test]
fn macros_of_open_document_are_macros() {
    let own = ["mimetype", "content.xml", "META-INF/manifest.xml"];
    let of = |more: &[&str]| zip_of(&[&own[..], more].concat());
    for (what, bytes, expected, has_macros) in [
        // What the office suite writes in a text without a macro.
        (
            "lists alone",
            of(&["Basic/script-lc.xml", "Basic/Standard/script-lb.xml"]),
            "odt",
            false,
        ),
        ("folders alone", of(&["Basic/", "Scripts/"]), "odt", false),
        (
            "a dialog",
            of(&["Dialogs/Standard/dialog-lb.xml"]),
            "odt",
            false,
        ),
        (
            "a macro",
            of(&["Basic/script-lc.xml", "Basic/Standard/Module1.xml"]),
            "ods",
            true,
        ),
        ("a script", of(&["Scripts/python/run.py"]), "odt", true),
        (
            "a macro under another name",
            of(&["Basic/Standard/Module1.xml"]),
            "dat",
            true,
        ),
        (
            "without a manifest",
            zip_of(&["Basic/Standard/Module1.xml"]),
            "odt",
            true,
        ),
        (
            "sources",
            zip_of(&["scripts/build.sh", "basic/one.txt"]),
            "zip",
            false,
        ),
        (
            "a book",
            zip_of(&["mimetype", "META-INF/manifest.xml", "scripts/page.js"]),
            "epub",
            false,
        ),
    ] {
        let found = examined(&bytes, &[expected]);
        assert_eq!(found.has_macros, has_macros, "{what}");
        assert!(!found.is_unread, "{what}");
    }
}

#[test]
fn a_program_of_macos_is_known_by_its_folder() {
    let bytes = zip_of(&[
        "Setup.app/Contents/Info.plist",
        "Setup.app/Contents/MacOS/Setup",
    ]);
    assert_eq!(names(&examined(&bytes, &["zip"])), "app");
    let bytes = zip_of(&[
        "app/Contents/one.txt",
        "www.example.com",
        "user@example.com",
    ]);
    assert_eq!(names(&examined(&bytes, &["zip"])), "txt");
}

#[test]
fn what_runs_in_a_drawing_or_in_rich_text_is_found() {
    let svg = |inner: &str| format!("<svg xmlns='http://www.w3.org/2000/svg'>{inner}</svg>");
    let far = " ".repeat(PIECE - 60);
    for (text, is_active) in [
        (svg("<path d='M0 0'/><text>on = off, script</text>"), false),
        (svg("<foreignObject><p>text</p></foreignObject>"), false),
        (svg("<a href='https://example.org'><rect/></a>"), false),
        (svg("<SCRIPT>x</SCRIPT>"), true),
        (svg("<svg:script/>"), true),
        (svg("<rect\nonload = 'x'/>"), true),
        (svg("<rect/onclick='x'/>"), true),
        (svg("<a href='javascript:x'/>"), true),
        (svg(&format!("{far}<script>")), true),
        (svg("<a href='&#74;avascript:x'/>"), true),
        (svg("<a href='&#x4A;avascript:x'/>"), true),
        (svg("<a href = \"x\" id='\"' onclick=\"x\"/>"), true),
        (svg("<a title='\u{2227}\u{2722}' onclick='x'/>"), true),
        (svg("<g><set to='x;javascript:y'/></g>"), true),
        (svg("<a href='java<script>"), true),
        (svg("<a href='&#106;avascript&#58'/>"), true),
        // Words, and not tags or attributes.
        (
            svg("<text>only = 3, onload = 4, javascript:x</text>"),
            false,
        ),
        (svg("<text>&#60;script></text>"), false),
        (
            svg("<a href='https://example.org/online=1 onload=2'/>"),
            false,
        ),
        (svg("<text style='unicode-bidi:embed'>a</text>"), false),
        (svg("<style>a:object{fill:red}</style>"), false),
        (
            svg("<g aria-label='on' data-on='1' one='2' only='3'/>"),
            false,
        ),
        (svg("<metadata/><formula/><g onx/>"), false),
        ("{\\rtf1 plain \\object text}".to_owned(), false),
        (
            "{\\rtf1{\\object\\objemb{\\*\\objdata 0105}}}".to_owned(),
            true,
        ),
    ] {
        assert_eq!(
            examined(text.as_bytes(), &[]).is_active,
            is_active,
            "{text:.80}"
        );
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        if text.starts_with('<') {
            assert_eq!(examined(&wide, &[]).is_active, is_active, "{text:.80}");
        }
    }
}

/// A browser goes by the name or the type.
#[test]
fn a_drawing_is_searched_whatever_it_starts_with() {
    let script = "<svg><script>x</script></svg>";
    let far = format!("<!--{}-->{script}", "x".repeat(5_000));
    for (text, is_active) in [
        (far, true),
        (format!("<!DOCTYPE other>{script}"), true),
        (
            "<s:svg xmlns:s='x'><s:script>x</s:script></s:svg>".to_owned(),
            true,
        ),
        ("<svg><a href='&#106;avascript:x'/></svg>".to_owned(), true),
        (
            "<svg><a href='&#x6A;&#x61vascript&#58;x'/></svg>".to_owned(),
            true,
        ),
        ("<svg><a href='java&#10;script:x'/></svg>".to_owned(), true),
        ("<svg><a href='java\n\tscript:x'/></svg>".to_owned(), true),
        (
            "<svg><a href='R&#38;D &amp; &#; & &#99999999999;javascript:x'/></svg>".to_owned(),
            true,
        ),
        (
            "<svg><text>R&#38;D &amp; & &#x; &#233;t&#233;</text></svg>".to_owned(),
            false,
        ),
        (
            format!("<!--{}--><svg><path/></svg>", "x".repeat(5_000)),
            false,
        ),
    ] {
        let found = examined(text.as_bytes(), &["svg"]);
        assert_eq!(found.is_active, is_active, "{text:.80}");
    }
    // What stands for something else may be a part of a script, unless it is the
    // address of a vocabulary, as Illustrator writes them.
    for (declared, is_unread) in [
        ("<!ENTITY ns_svg 'http://www.w3.org/2000/svg'>", false),
        ("<!ENTITY ns_x \"https://ns.example.org/\" >", false),
        ("<!ENTITY j 'java'><!ENTITY s 'script:x'>", true),
        ("<!ENTITY a 'http://&#60;script>'>", true),
        ("<!ENTITY % a 'x'>", true),
        ("<!ATTLIST svg onload CDATA 'x'>", true),
    ] {
        let text = format!("<!DOCTYPE svg [{declared}]><svg><path/></svg>");
        let found = examined(text.as_bytes(), &["svg"]);
        assert_eq!(
            (found.is_unread, found.is_active),
            (is_unread, false),
            "{text}"
        );
        // It is no way to hide the script that is there.
        let text = text.replace("<path/>", "<script/>");
        assert!(examined(text.as_bytes(), &["svg"]).is_active, "{text}");
    }
    assert!(examined(b"<svg>\x1b$B</svg>", &["svg"]).is_unread);
    // Compressed, nobody sees whether it does.
    for ends in [&["svgz"][..], &["svg", "gz"], &["svg"]] {
        assert!(examined(b"\x1f\x8b\x08\0\0\0\0\0\0\xff-", ends).is_unread);
    }
    let named = b"\x1f\x8b\x08\x08\0\0\0\0\0\xffplan.svg\0-";
    assert!(examined(named, &["gz"]).is_unread);
}

/// A document of OpenDocument in one text has its macros in elements.
#[test]
fn macros_in_a_flat_document_are_found() {
    let document = |scripts: &str| {
        format!(
            "<?xml version='1.0'?>\n<office:document><office:scripts>{scripts}</office:scripts>"
        )
    };
    let library = "<ooo:library-embedded ooo:name='Standard'/>";
    let module = "<ooo:module ooo:name='Module1'>Sub x</ooo:module>";
    for (text, ends, has_macros) in [
        (document(library), &["fods"][..], false),
        (document("<script:event-listener/>module"), &["fods"], false),
        (document(module), &["fods"], true),
        (document(module), &["xml"], true),
        (document(module), &[], true),
        // Whatever it starts with, by its name.
        (format!("<x/>{module}"), &["fodt"], true),
        (format!("<x/>{module}"), &["xml"], false),
    ] {
        let found = examined(text.as_bytes(), ends);
        assert_eq!(found.has_macros, has_macros, "{ends:?} {text}");
        assert!(!found.is_unread);
    }
}

/// A script is a part of a project, or what the archive is sent for.
#[test]
fn a_project_is_told_from_a_script_with_a_decoy() {
    let pictures = ["1.jpg", "2.jpg", "3.jpg", "4.jpg", "5.jpg"];
    let with = |more: &[&'static str]| [&pictures[..], more].concat();
    // Whether it has several files, and whether it is a project.
    for (names, expected) in [
        (vec!["index.html", "style.css", "script.js"], (false, true)),
        (
            vec!["site/index.html", "site/a.css", "site/js/a.js"],
            (false, true),
        ),
        (
            vec!["app\\package.json", "app\\README.md", "app\\index.js"],
            (false, true),
        ),
        (vec!["./Tool.sln", "./a/a.cs", "./build.cmd"], (false, true)),
        (with(&["tools/build.bat"]), (true, true)),
        // Nothing but scripts, and what one opens.
        (vec!["a.js"], (false, false)),
        (
            vec!["a.js", "b.js", "c.ps1", "d.js", "e.js", "f/g.js"],
            (false, false),
        ),
        (vec!["invoice.js", "read me.txt"], (false, false)),
        (vec!["index.html", "invoice.js"], (false, false)),
        (with(&["invoice.js"]), (true, false)),
        // One folder around all of them is none.
        (
            vec![
                "p/1.jpg", "p/2.jpg", "p/3.jpg", "p/4.jpg", "p/5.jpg", "p/a.js",
            ],
            (true, false),
        ),
        // The mark of something else that lies deeper, and names that are there
        // twice or come from macOS.
        (
            vec!["a.js", "lib/package.json", "lib/a.txt"],
            (false, false),
        ),
        (
            vec!["x/a.js", "1.jpg", "1.jpg", "1.jpg", "1.jpg", "1.jpg"],
            (false, false),
        ),
        (
            vec![
                "p/package.json",
                "p/a.js",
                "__MACOSX/p/._a.js",
                "p/.DS_Store",
            ],
            (false, false),
        ),
        // Nothing here is one of the files a project has beside its scripts.
        (
            vec!["x/a.js", "1.lnk", "2.bat", "3.zip", "4.docm", "5.pyc"],
            (false, false),
        ),
        (with(&[]), (true, false)),
    ] {
        let found = examined(&files::zip_of(&names), &["zip"]);
        assert_eq!(
            (found.has_several_files, found.is_project),
            expected,
            "{names:?}"
        );
    }
    let site = ["index.html", "a.css", "a.js"];
    // In a tar, whose long names are in two parts.
    let mut tar: Vec<u8> = Vec::new();
    for name in with(&["a.js"]) {
        let mut entry = files::tar_file(name, b"");
        if name == "a.js" {
            entry[345..350].copy_from_slice(b"tools");
            let sum = entry[..148].iter().chain(&entry[156..512]);
            let sum = sum.map(|&byte| u32::from(byte)).sum::<u32>() + 8 * 32;
            entry[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        }
        tar.extend(entry);
    }
    tar.extend([0; 1024]);
    assert!(examined(&tar, &["tar"]).is_project);
    // Nobody sees what is locked, and what two tools may read otherwise.
    let locked = site.map(|name| Zipped {
        flags: 1,
        ..zipped(name)
    });
    assert!(!examined(&zip(&locked), &["zip"]).is_project);
    let disputed = [files::zip_of(&site), files::zip_of(&["a.js"])].concat();
    let found = examined(&disputed, &["zip"]);
    assert!(found.is_unread && !found.is_project);
}

/// What runs on both sides of the end of a piece.
#[test]
fn a_script_is_found_across_two_pieces() {
    let script = "<script>";
    for before in 1..script.len() {
        let text = format!("<svg>{}{script}", "x".repeat(PIECE - 5 - before));
        assert!(examined(text.as_bytes(), &[]).is_active, "{before}");
    }
}

/// An archive of more files than are read, and one whose headers lead back.
#[test]
fn past_a_limit_a_directory_is_unread() {
    let long = Zipped {
        name: vec![b'a'; 60_000],
        local_name: b"a".to_vec(),
        ..zipped("")
    };
    let count = ARCHIVE_DIRECTORY_MAX_BYTES / 60_000 + 1;
    let mut many = vec![long; count];
    many.push(zipped("setup.exe"));
    let found = examined(&zip(&many), &["zip"]);
    assert!(found.is_unread);
    assert_eq!(names(&found), "");

    // Each file counts in the directory and by its own header.
    for (count, is_unread) in [
        (ARCHIVE_ENTRIES_MAX, false),
        (ARCHIVE_ENTRIES_MAX + 1, true),
    ] {
        let found = examined(&zip(&vec![zipped("a"); count]), &["zip"]);
        assert_eq!(found.is_unread, is_unread, "{count}");
    }

    let text = "QUJD".repeat(10 * PIECE);
    let mut file = FileReader::new(text.as_bytes(), &TransferEncoding::Base64, &|| true);
    while file.size().is_ok() && file.at(0).is_ok() && file.at((9 * PIECE) as u64).is_ok() {}
    assert!(examine(&mut file, &["zip"]).expect("not stopped").is_unread);
}

/// The name that was read counts, whatever is wrong behind it.
#[test]
fn a_rar_5_whose_records_are_lost_keeps_its_name() {
    let file = files::rar5_with_lost_records(b"setup.exe");
    let found = examined(&[files::RAR5_START, &file].concat(), &["rar"]);
    assert_eq!(names(&found), "exe");
    assert!(found.is_unread);
}

/// Damaged in any way it is read without a panic, and the same whatever it is
/// encoded in; told to stop at any time, it stops.
#[test]
fn damaged_files_are_read_or_said_to_be_unread() {
    let mut choice = Choice(0x4_8001);
    let start: Vec<Vec<u8>> = ["python-stream.zip", "windows.zip", "rar5.rar", "gnu.tar"]
        .map(written)
        .into_iter()
        .chain([
            files::rar4(&[files::rar4_file(b"a.exe", 0, b"content")]),
            files::tnef("A.EXE", "a.docm", b"content"),
            files::office(&["word/vbaProject.bin"]),
            files::compound(files::OLD_DOCUMENT, [0; 16]),
        ])
        .collect();
    for _ in 0..20_000 {
        let mut bytes = start[choice.below(start.len())].clone();
        for _ in 0..=choice.below(4) {
            let at = choice.below(bytes.len());
            match choice.below(4) {
                0 => bytes[at] = 0xff,
                1 => bytes[at] = 0,
                2 => bytes[at] = bytes[at].wrapping_add(1),
                _ => bytes.truncate(at.max(1)),
            }
        }
        let expected: &[&str] = [&[][..], &["zip"], &["doc"]][choice.below(3)];
        let found = examined(&bytes, expected);
        let text = shapes::base64(&bytes);
        let encoding = TransferEncoding::Base64;
        let asked = Cell::new(0);
        let goes_on = || {
            asked.set(asked.get() + 1);
            true
        };
        let mut file = FileReader::new(text.as_bytes(), &encoding, &goes_on);
        assert_eq!(examine(&mut file, expected), Ok(found));
        let last = choice.below(asked.get());
        asked.set(0);
        let goes_on = || asked.replace(asked.get() + 1) < last;
        let mut file = FileReader::new(text.as_bytes(), &encoding, &goes_on);
        assert_eq!(examine(&mut file, expected), Err(Stopped));
    }
}

/// The formats, one after the other: one that is new has no place in it, and a file
/// below, until it is written here.
fn after(format: Format) -> Option<Format> {
    Some(match format {
        Format::Executable => Format::Installer,
        Format::Installer => Format::WindowsShortcut,
        Format::WindowsShortcut => Format::CompiledHelp,
        Format::CompiledHelp => Format::Cabinet,
        Format::Cabinet => Format::DiskImage,
        Format::DiskImage => Format::Compound,
        Format::Compound => Format::FlatDocument,
        Format::FlatDocument => Format::Notebook,
        Format::Notebook => Format::Html,
        Format::Html => Format::Svg,
        Format::Svg => Format::Rtf,
        Format::Rtf => Format::Pdf,
        Format::Pdf => Format::Zip,
        Format::Zip => Format::Rar5,
        Format::Rar5 => Format::Rar4,
        Format::Rar4 => Format::Tar,
        Format::Tar => Format::Gzip,
        Format::Gzip => Format::Compressed,
        Format::Compressed => Format::ClosedArchive,
        Format::ClosedArchive => Format::Tnef,
        Format::Tnef => Format::Picture,
        Format::Picture => Format::Media,
        Format::Media => return None,
    })
}

/// Files of `format` that take the longest to read for their size.
fn worst(format: Format) -> Vec<Vec<u8>> {
    let large = |start: &[u8], piece: &[u8]| {
        let mut file = start.to_vec();
        file.extend(piece.repeat((4 << 20) / piece.len()));
        vec![file]
    };
    let names = ["\0".repeat(1_000_000), "a/".repeat(500_000)];
    match format {
        Format::Executable => large(&files::program(), b"PK\x05\x06"),
        Format::Installer => {
            let class = *b"\x84\x10\x0c\0\0\0\0\0\xc0\0\0\0\0\0\0\x46";
            large(&files::compound(&[("Root Entry", 5)], class), b"\0")
        }
        Format::WindowsShortcut => {
            let start = b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46";
            large(start, b"PK\x05\x06")
        }
        Format::CompiledHelp => large(b"ITSF", b"PK\x05\x06"),
        Format::Cabinet => large(b"MSCF\0\0", b"PK\x05\x06"),
        Format::DiskImage => large(b"conectix", b"PK\x05\x06"),
        Format::Compound => {
            let document = files::compound(files::OLD_DOCUMENT, [0; 16]);
            large(&document, &document[1024..1152])
        }
        Format::FlatDocument => large(
            b"<?xml version='1.0'?><office:document xmlns:office='x'>",
            b"<a>",
        ),
        Format::Notebook => large(
            b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3",
            b"PK\x05\x06",
        ),
        Format::Html => large(b"<html>", b"<a>"),
        Format::Svg => [&b"<g>"[..], b" a='on' a=\"j\"", b"&#x6A;", b" onaaaaaaaaa"]
            .iter()
            .flat_map(|piece| large(b"<svg", piece))
            .collect(),
        Format::Rtf => large(b"{\\rtf1", b"\\obj"),
        Format::Pdf => large(b"%PDF-1.7", b"content"),
        Format::Zip => vec![
            files::zip_of_one_header(vec![0; 65_000], 385),
            files::zip_of_one_header(b"a\0".repeat(32_500), 385),
            files::zip_of_one_header(vec![b'/'; 65_000], 385),
        ],
        Format::Rar5 => vec![
            [files::RAR5_START, &files::rar5_file(&vec![0; 2_000_000])].concat(),
            [
                files::RAR5_START,
                &files::rar5_file(&b"/".repeat(2_000_000)),
            ]
            .concat(),
            [
                files::RAR5_START,
                &files::rar5_with_records(&[0; 2_000_000]),
            ]
            .concat(),
        ],
        Format::Rar4 => {
            let names = [vec![0; 60_000], b"/".repeat(60_000)];
            let files = names.map(|name| files::rar4_file(&name, 0, b""));
            files.map(|file| files::rar4(&vec![file; 60])).to_vec()
        }
        Format::Tar => names
            .iter()
            .map(|name| files::tar_attributes(&[&format!("path={name}")]))
            .chain([files::tar_attributes(&vec!["path=a.txt"; 40_000])])
            .map(|attributes| [files::tar_file("a.txt", b""), attributes].concat())
            .collect(),
        Format::Gzip => vec![[&b"\x1f\x8b\x08\x08\0\0\0\0\0\0"[..], &[b'/'; 4 << 20]].concat()],
        Format::Compressed => large(b"\xfd7zXZ\0", b"PK\x05\x06"),
        Format::ClosedArchive => large(b"7z\xbc\xaf\x27\x1c", b"PK\x05\x06"),
        Format::Tnef => names
            .iter()
            .map(|name| {
                let title = files::tnef_attribute(0x0001_8010, name.as_bytes());
                [&b"\x78\x9f\x3e\x22\0\0"[..], &title].concat()
            })
            .collect(),
        Format::Picture => large(b"\x89PNG\r\n\x1a\n", b"PK\x05\x06"),
        Format::Media => large(b"OggS", b"PK\x05\x06"),
    }
}

/// Whatever a file is, its reader asks often whether to go on, and does nothing more
/// once it is told to stop.
#[test]
fn no_reader_goes_on_for_long_without_asking() {
    /// Of a build that is not optimized.
    const STRETCH: Duration = Duration::from_millis(100);
    let mut next = Some(Format::Executable);
    while let Some(format) = next {
        for (which, bytes) in worst(format).iter().enumerate() {
            for expected in [&[][..], &["zip"], &["svg"]] {
                let what = format!("{format:?} {which} {expected:?}");
                let asked = Cell::new(0);
                let (found, stretch) = Looks::stretch_of(STRETCH, |looks| {
                    asked.set(0);
                    let goes_on = || {
                        asked.set(asked.get() + 1);
                        looks.go_on()
                    };
                    let plain = TransferEncoding::Binary;
                    let mut file = FileReader::new(bytes, &plain, &goes_on);
                    examine(&mut file, expected).expect("not stopped")
                });
                assert_eq!(found.format, Some(format), "{what}");
                assert!(stretch <= STRETCH, "{what}: {stretch:?}");
                let count = asked.get();
                for last in [0, 1, count / 2, count - 1].map(|last| last.min(count - 1)) {
                    asked.set(0);
                    let goes_on = || asked.replace(asked.get() + 1) < last;
                    let plain = TransferEncoding::Binary;
                    let mut file = FileReader::new(bytes, &plain, &goes_on);
                    assert_eq!(examine(&mut file, expected), Err(Stopped), "{what}");
                    assert_eq!(asked.get(), last + 1, "{what}: it went on");
                }
            }
        }
        next = after(format);
    }
}

/// However few files say so many names, no more are taken than of the longest list.
#[test]
fn no_more_names_are_taken_than_an_archive_may_have_files() {
    const NAMES: usize = 32_500;
    let zip_with = |files: usize| {
        let name = b"a\0".repeat(NAMES);
        let file = |_| Zipped {
            name: name.clone(),
            local_name: name.clone(),
            ..zipped("")
        };
        zip(&(0..files).map(file).collect::<Vec<_>>())
    };
    // Each has them twice.
    let most = NAMES_MAX / (2 * (NAMES + 1));
    assert!(!examined(&zip_with(most), &[]).is_unread);
    assert!(examined(&zip_with(most + 1), &[]).is_unread);
}

/// The header before a file is read once, however many entries say it is theirs.
#[test]
fn a_header_many_entries_share_is_read_once() {
    const NAMES: usize = 32_500;
    let asked_for = |entries: usize| {
        let zip = files::zip_of_one_header(b"a\0".repeat(NAMES), entries);
        let asked = Cell::new(0);
        let goes_on = || {
            asked.set(asked.get() + 1);
            true
        };
        let mut file = FileReader::new(&zip, &TransferEncoding::Binary, &goes_on);
        assert!(examine(&mut file, &[]).expect("not stopped").is_unread);
        asked.get()
    };
    assert!(asked_for(50) - asked_for(2) < NAMES);
}
