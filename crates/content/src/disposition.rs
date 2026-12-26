//! The header that has a browser save a file under its name (RFC 6266). The
//! name is what a stranger wrote.

use std::fmt::Write;

use tabellarius_mime::saved_name;

/// The bytes of a name of a file, as the file systems count them.
const NAME_MAX_BYTES: usize = 255;
/// Those of its extension, its dot included, that are kept when it is cut.
const EXTENSION_MAX_BYTES: usize = 32;

/// What a file system or a shell reads for something else, and a browser
/// replaces each in its own way.
const RESERVED: &[char] = &['"', '*', ':', '<', '>', '?', '|'];

/// What Windows reads for a device, whatever extension follows.
const DEVICES: &[&str] = &["AUX", "CON", "CONIN$", "CONOUT$", "NUL", "PRN"];
/// Those that a digit follows, which may be written above the line.
const NUMBERED_DEVICES: &[&str] = &["COM", "LPT"];

fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.trim_end().to_ascii_uppercase();
    let is_numbered = |device: &&str| {
        let number = stem.strip_prefix(*device);
        number.is_some_and(|number| {
            let mut digits = number.chars();
            let digit = digits
                .next()
                .is_some_and(|digit| "0123456789\u{b9}\u{b2}\u{b3}".contains(digit));
            digit && digits.next().is_none()
        })
    };
    DEVICES.contains(&stem.as_str()) || NUMBERED_DEVICES.iter().any(is_numbered)
}

/// `name`, or another when a system reads it for a device.
fn no_device(mut name: String) -> String {
    if is_device(&name) {
        name.insert(0, '_');
    }
    name
}

/// The `Content-Disposition` of a file whose sender calls it `name`: always an
/// attachment, never a page. A name nothing is left of gives none.
pub fn attachment(name: Option<&str>) -> String {
    let Some(name) = name.and_then(clean_name) else {
        return "attachment".to_owned();
    };
    // For the clients that know `filename` alone. No escape is written: they
    // disagree on how one is read.
    let ascii: String = name
        .chars()
        .map(|character| {
            let is_plain = character.is_ascii_alphanumeric() || " ()+,-.=@_".contains(character);
            if is_plain { character } else { '_' }
        })
        .collect();
    let mut header = format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''");
    for byte in name.bytes() {
        // `attr-char` of RFC 8187, section 3.2.1.
        if byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&byte) {
            header.push(char::from(byte));
        } else {
            // Writing to a text does not fail.
            let _ = write!(header, "%{byte:02X}");
        }
    }
    header
}

/// What a file is called here when its sender calls it `name`: what a system
/// makes of it, which is also what the filter goes by, with no hidden file, no
/// device, nothing that moves the extension out of sight, and as long as a file
/// system takes. `None` when nothing is left.
pub fn clean_name(name: &str) -> Option<String> {
    let name = saved_name(name);
    let characters = name.chars().map(|character| match character {
        blank if blank.is_whitespace() => ' ',
        reserved if RESERVED.contains(&reserved) => '_',
        other => other,
    });
    let mut name = String::new();
    for character in characters {
        // One blank says as much as many, and none belongs before an extension.
        if character == ' ' && name.ends_with(' ') {
            continue;
        }
        if character == '.' && name.ends_with(' ') {
            name.pop();
        }
        name.push(character);
    }
    let name = no_device(name.trim_start_matches(['.', ' ']).to_owned());
    let name = name.as_str();
    let extension = name
        .rfind('.')
        .map(|dot| &name[dot..])
        .filter(|extension| extension.len() <= EXTENSION_MAX_BYTES)
        .unwrap_or_default();
    let name = if name.len() <= NAME_MAX_BYTES {
        name.to_owned()
    } else {
        let stem = &name[..name.len() - extension.len()];
        let kept = stem.floor_char_boundary(NAME_MAX_BYTES - extension.len());
        let kept = &stem[..kept];
        if extension.is_empty() {
            // The cut makes no extension out of what is none.
            let cut = saved_name(&kept.replace(['.', '\u{ff0e}'], "_")).into_owned();
            // One is left when all that followed it is dropped at the end.
            no_device(cut)
        } else {
            // It may leave a space or a dot before the extension.
            format!("{}{extension}", kept.trim_end_matches(['.', ' ']))
        }
    };
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
#[path = "../tests/support/disposition.rs"]
mod strict;

#[cfg(test)]
mod tests {
    use tabellarius_mime::{FileKind, extension};

    use super::*;

    #[test]
    fn a_hostile_name_is_a_name_and_nothing_else() {
        let long = format!("{}.pdf", "\u{e9}".repeat(400));
        let cut = format!("{}.pdf", "\u{e9}".repeat(125));
        let no_program = format!("{}.exe{}", "a".repeat(251), "b".repeat(40));
        let no_program_cut = format!("{}_exe", "a".repeat(251));
        let device_cut = format!("LPT\u{b2}{}ab", "\u{fffd}".repeat(90));
        for (name, expected) in [
            ("report.pdf", Some("report.pdf")),
            ("a\"\r\nX: y", Some("a_X_ y")),
            ("a\"; filename=\"b.exe", Some("a_; filename=_b.exe")),
            ("../\u{e9}.exe", Some("\u{e9}.exe")),
            ("C:\\Windows\\cmd.exe", Some("cmd.exe")),
            ("..", None),
            ("a/", None),
            ("", None),
            (" . ", None),
            ("\u{202e}\r\n", None),
            (".bashrc", Some("bashrc")),
            // It would show as `exe.jpg`.
            ("photo\u{202e}gpj.exe", Some("photogpj.exe")),
            ("photo.jpg.exe. .", Some("photo.jpg.exe")),
            ("a\u{200b}b\tc\u{a0}d", Some("abc d")),
            ("invoice.pdf \u{2003}  \u{a0} .exe", Some("invoice.pdf.exe")),
            ("a \u{3000} b.txt", Some("a b.txt")),
            ("a*b<c>d?e|f:g", Some("a_b_c_d_e_f_g")),
            ("CON.pdf", Some("_CON.pdf")),
            ("nul", Some("_nul")),
            ("aux .txt", Some("_aux.txt")),
            ("Com1.tar.gz", Some("_Com1.tar.gz")),
            ("LPT\u{b9}", Some("_LPT\u{b9}")),
            ("COM10.txt", Some("COM10.txt")),
            ("contract.pdf", Some("contract.pdf")),
            ("100%.txt", Some("100%.txt")),
            (&long, Some(&cut)),
            // The cut has no program of what is none.
            (&no_program, Some(&no_program_cut)),
            // Nor a device: what turns the line is dropped at the end.
            (&device_cut, Some("_LPT\u{b2}")),
            ("notes.txt;", Some("notes.txt")),
            ("setup.js::$DATA", Some("setup.js")),
            // What the reader of the header leaves for what turns the line.
            (
                "photo\u{fffd}gpj.e\u{fffd}xe\u{fffd}",
                Some("photo\u{fffd}gpj.exe"),
            ),
        ] {
            let clean = clean_name(name);
            assert_eq!(clean.as_deref(), expected, "{name:?}");
            assert_eq!(clean.as_deref().and_then(clean_name), clean, "{name:?}");
            strict::check(&attachment(Some(name)), clean.as_deref());
        }
        assert_eq!(attachment(None), "attachment");
    }

    /// The filter judged the message by what its files are called.
    #[test]
    fn no_file_is_saved_as_what_the_filter_did_not_see() {
        let long = "b".repeat(300);
        let drawn = [
            ".", ".", "exe", "js", "pdf", "a", " ", "\u{a0}", "\u{200b}", "\u{fffd}", "\u{ff0e}",
            ";", ",", "_", "'", "\"", "*", "::$DATA", ":", "$", "/", "<", "\0", &long,
        ];
        let mut draw = draws();
        let mut count = 0;
        for _ in 0..200_000 {
            let name: String = (0..=draw(7)).map(|_| drawn[draw(drawn.len())]).collect();
            let kind = |name: &str| FileKind::of_extension(&extension(name)?);
            let saved = clean_name(&name);
            if let Some(kind_saved) = saved.as_deref().and_then(kind) {
                assert_eq!(kind(&name), Some(kind_saved), "{name:?} as {saved:?}");
                count += 1;
            }
        }
        assert!(count > 1_000, "{count}");
    }

    /// Numbers under a bound, the same each time.
    fn draws() -> impl FnMut(usize) -> usize {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        move |bound| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        }
    }

    /// Names drawn from the characters that end something.
    #[test]
    fn no_name_leaves_its_header() {
        const DRAWN: &[char] = &[
            'a',
            'Z',
            '.',
            '/',
            '\\',
            '"',
            '\'',
            ';',
            '=',
            '%',
            '*',
            '<',
            '|',
            '\r',
            '\n',
            '\0',
            ' ',
            ',',
            '\u{e9}',
            '\u{202e}',
            '\u{1f600}',
            '\u{2028}',
            '\u{7f}',
            '\u{fffd}',
            '\u{ff0e}',
        ];
        let mut draw = draws();
        for _ in 0..20_000 {
            let length = if draw(20) == 0 { 400 } else { draw(12) };
            let name: String = (0..length).map(|_| DRAWN[draw(DRAWN.len())]).collect();
            let clean = clean_name(&name);
            strict::check(&attachment(Some(&name)), clean.as_deref());
            if let Some(clean) = clean {
                assert_eq!(clean_name(&clean).as_ref(), Some(&clean), "{name:?}");
            }
        }
    }
}
