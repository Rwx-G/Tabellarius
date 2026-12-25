use std::cell::Cell;
use std::fs;
use std::path::Path;

use super::reader::PIECE;
use super::*;
use crate::choice::Choice;
use crate::message::TransferEncoding;

#[path = "../../tests/support/files.rs"]
mod files;
#[expect(dead_code, reason = "the tests of the messages use the rest")]
#[path = "../../tests/support/shapes.rs"]
mod shapes;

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
        (old(&[("_VBA_PROJECT_CUR", 1)]), true),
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

    let text = "QUJD".repeat(10 * PIECE);
    let mut file = FileReader::new(text.as_bytes(), &TransferEncoding::Base64, &|| true);
    while file.size().is_ok() && file.at(0).is_ok() && file.at((9 * PIECE) as u64).is_ok() {}
    assert!(examine(&mut file, &["zip"]).expect("not stopped").is_unread);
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
