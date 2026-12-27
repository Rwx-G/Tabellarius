//! What must hold of any file that is examined, and of any name. Shared by the
//! tests of the crate and the fuzz targets.

#![allow(dead_code, reason = "each of those that include it uses a part of it")]

use std::time::Duration;

use tabellarius_mime::{Bodies, Examined, FileKind, examine, extension, read, saved_name};

use looks::Looks;

use super::files::{Zipped, zip, zipped};

#[path = "looks.rs"]
mod looks;

/// The longest that reading may go on without asking whether to stop, in a build
/// that is as slow as that of the fuzzers.
const STRETCH: Duration = Duration::from_millis(50);

/// `bytes` as the only part of a message.
fn examined_in(mail: &[u8], expected: &[&str]) -> Examined {
    let message = read(mail);
    let (found, stretch) = Looks::stretch_of(STRETCH, |looks| {
        let goes_on = || looks.go_on();
        let mut bodies = Bodies::new(&message, mail);
        let mut file = bodies.file(0, &goes_on).expect("one part");
        examine(&mut file, expected).expect("never told to stop")
    });
    assert!(
        stretch <= STRETCH,
        "{stretch:?} without a look at the budget"
    );
    found
}

fn plain(bytes: &[u8], expected: &[&str]) -> Examined {
    examined_in(&[b"Content-Type: a/b\n\n", bytes].concat(), expected)
}

/// Holds what is found in `bytes` to all that is true of any file.
pub fn check_file(bytes: &[u8], base64: impl Fn(&[u8]) -> String, expected: &[&str]) {
    let found = plain(bytes, expected);
    let text = base64(bytes);
    let header = "Content-Type: a/b\nContent-Transfer-Encoding: base64\n\n";
    let encoded = examined_in(&[header.as_bytes(), text.as_bytes()].concat(), expected);
    assert_eq!(encoded, found, "it is not the same in base64");
    let mut names = found.names.iter();
    assert!(names.all(|name| FileKind::of_extension(name).is_some()));
    assert!(!found.is_unread || !bytes.is_empty());

    let file = Zipped {
        content: bytes.to_vec(),
        ..zipped("notes.txt")
    };
    let outer = plain(&zip(&[file]), &["zip"]);
    assert!(outer.names.contains("txt"), "a name of a zip is lost");
    // What it holds may end a zip of its own where this one ends.
    assert!(outer.is_unread || outer.names.len() == 1);
}

/// Holds the end of `name` to what it is, alone and out of a message.
pub fn check_name(name: &str) {
    let end = extension(name);
    if let Some(end) = &end {
        let whole = saved_name(name).to_lowercase();
        // What follows the last dot, but for the characters that show nothing.
        let mut last = whole.rsplit('.').next().unwrap_or_default().chars();
        let is_there = end.chars().all(|wanted| last.any(|found| found == wanted));
        assert!(is_there, "{end:?} of {name:?}");
    }
    // Longer names are cut, and what is blank is no name.
    if name.len() > 1_000 || name.trim().is_empty() {
        return;
    }
    let value: String = name.bytes().map(|byte| format!("%{byte:02X}")).collect();
    let mail = format!("Content-Disposition: attachment; filename*=utf-8''{value}\n\n");
    let message = read(mail.as_bytes());
    let known = end.as_deref().and_then(FileKind::of_extension);
    let ends = &message.parts[0].file_names.ends;
    let told = ends.first().and_then(|end| FileKind::of_extension(end));
    assert_eq!(told, known, "the end of {name:?} in a message");
}
