//! Files as messages carry them, read out of whole messages.

#![forbid(unsafe_code)]

#[path = "support/examined.rs"]
mod examined;
#[path = "support/files.rs"]
mod files;
#[expect(dead_code, reason = "the tests of the messages use the rest")]
#[path = "support/shapes.rs"]
mod shapes;

use std::fs;
use std::path::Path;

use tabellarius_mime::{Bodies, FileKind, Format, examine, extension_of_type, read};

/// What a message whose parts have these headers and bodies says of each file:
/// the kinds its names and its type say, and its format.
fn told(headers: &str, body: &str) -> (Vec<FileKind>, Option<Format>) {
    let mail = format!("{headers}\n\n{body}");
    let message = read(mail.as_bytes());
    let part = &message.parts[0];
    let mut ends: Vec<&str> = part.file_names.ends.iter().copied().collect();
    if ends.is_empty() {
        ends.extend(extension_of_type(&part.media_type, &part.media_subtype));
    }
    let mut bodies = Bodies::new(&message, mail.as_bytes());
    let mut file = bodies.file(0, &|| true).expect("one part");
    let found = examine(&mut file, &ends).expect("not stopped");
    assert!(!found.is_unread && !found.is_locked && !found.has_macros && !found.is_active);
    let kinds = ends.iter().filter_map(|end| FileKind::of_extension(end));
    (kinds.collect(), found.format)
}

/// The files of ordinary mail are none of what a policy refuses.
#[test]
fn the_files_of_ordinary_mail_are_what_they_say() {
    let base64 = |bytes: &[u8]| shapes::base64(bytes);
    let sources = files::zip_of(&["site/index.html", "site/app.js"]);
    for (headers, body, kind, format) in [
        (
            "Content-Type: application/msword; name=letter.doc",
            base64(&files::compound(files::OLD_DOCUMENT, [0; 16])),
            FileKind::Document,
            Some(Format::Compound),
        ),
        (
            "Content-Type: application/octet-stream; name=accounts.xlsx",
            base64(&files::office(&["xl/workbook.xml"])),
            FileKind::Document,
            Some(Format::Zip),
        ),
        (
            "Content-Type: application/pdf; name=\"Invoice 12.pdf\"",
            base64(b"%PDF-1.7\n"),
            FileKind::Pdf,
            Some(Format::Pdf),
        ),
        (
            "Content-Type: application/zip; name=sources.zip",
            base64(&sources),
            FileKind::Archive,
            Some(Format::Zip),
        ),
        (
            "Content-Type: application/pkcs7-signature; name=smime.p7s",
            base64(b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"),
            FileKind::Signature,
            None,
        ),
        (
            "Content-Type: text/calendar; name=invite.ics",
            base64(b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"),
            FileKind::Calendar,
            None,
        ),
    ] {
        let headers = format!("{headers}\nContent-Transfer-Encoding: base64");
        assert_eq!(told(&headers, &body), (vec![kind], format), "{headers}");
    }
}

/// Random files out of those that are known, and random names.
#[test]
fn what_is_true_of_any_file_is_true_of_these() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/files");
    let mut count = 0;
    for entry in fs::read_dir(dir).expect("the archives") {
        let bytes = fs::read(entry.expect("an archive").path()).expect("its bytes");
        for expected in [&[][..], &["zip"]] {
            examined::check_file(&bytes, shapes::base64, expected);
            examined::check_file(&bytes[..bytes.len() / 2], shapes::base64, expected);
        }
        count += 1;
    }
    assert!(count > 0);
    for name in [
        "a.exe",
        "a.exe. .",
        "A.EXE\u{200b}",
        "a",
        ".exe",
        "a.tar.gz",
        "a.exe\0",
        "a.\u{e9}xe",
        "a.exe\r\n",
        "a/b.c\\d.js",
        "a.\u{130}",
        "a.exe\u{202e}",
        "a.\u{fffd}exe",
        "a.js::$DATA",
    ] {
        examined::check_name(name);
    }
}
