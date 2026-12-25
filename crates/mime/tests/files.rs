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

/// The ends of the names Outlook blocks, as Microsoft published them ("Blocked
/// attachments in Outlook") on 2026-11-26; read on 2026-12-25.
const BLOCKED_BY_OUTLOOK: &str = "\
    ade adp apk app appcontent-ms application appref-ms appx asp aspx asx bas bat bgi cab cdxml \
    cer chm cmd cnt com cpl crt csh der diagcab exe fxp gadget grp hlp hpj hta htc img inf ins \
    iso isp its jar jnlp js jse ksh library-ms lnk mad maf mag mam maq mar mas mat mau mav maw \
    mcf mda mdb mde mdt mdw mdz msc mht mhtml msh msh1 msh2 mshxml msh1xml msh2xml msi msp mst \
    msu ops osd pcd pif pl plg prf prg printerexport ps1 ps1xml ps2 ps2xml psc1 psc2 psd1 psdm1 \
    pssc pst py pyc pyo pyw pyz pyzw reg scf scr sct search-ms settingcontent-ms shb shs theme \
    tmp udl url vb vbe vbp vbs vhd vhdx vsmacros vsw webpnp website ws wsb wsc wsf wsh xbap xll \
    xnk";

/// Those that are taken here on purpose, and why.
const TAKEN_ON_PURPOSE: &[(&str, &str)] = &[
    ("asp aspx", "a source, which runs on a server alone"),
    ("bas vbp", "a source, which an editor opens"),
    (
        "csh ksh pl py",
        "a source developers send, which runs where its language is installed",
    ),
    (
        "cer crt der",
        "a certificate, which mail about certificates has",
    ),
    (
        "ins",
        "the way to install a package of LaTeX, in most of them",
    ),
    ("mat", "data of MATLAB"),
    (
        "mar",
        "an archive of other programs, and a report of Access only on its host",
    ),
    (
        "msh",
        "a mesh of an engineer: the shell never came out under that name",
    ),
    ("cdxml", "a drawing of a molecule"),
    ("mcf pcd", "a picture or a film today"),
    ("pst", "a mailbox, in which nothing runs"),
    (
        "cnt hpj plg",
        "a text beside a help file or a project, which runs nothing alone",
    ),
    (
        "tmp",
        "it says nothing, and nothing opens it: the bytes are judged",
    ),
];

/// Each kind that has a rule against it, or a reason to have none.
#[test]
fn what_outlook_blocks_has_a_rule_or_a_reason() {
    let taken: Vec<&str> = TAKEN_ON_PURPOSE
        .iter()
        .flat_map(|(ends, _)| ends.split(' '))
        .collect();
    let blocked: Vec<&str> = BLOCKED_BY_OUTLOOK.split_whitespace().collect();
    for end in &blocked {
        let has_rule = matches!(
            FileKind::of_extension(end),
            Some(
                FileKind::Program
                    | FileKind::OldProgram
                    | FileKind::Script
                    | FileKind::ProjectScript
                    | FileKind::MacroDocument
                    | FileKind::Page
                    | FileKind::Shortcut
            )
        );
        assert_ne!(has_rule, taken.contains(end), "{end}");
    }
    assert!(taken.iter().all(|end| blocked.contains(end)));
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
