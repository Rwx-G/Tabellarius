//! Reads a `Content-Disposition` as strictly as a browser could, for the unit
//! tests and the fuzz target.

/// The name in ASCII and the encoded one of an attachment: `None` for
/// anything but `attachment` and these two parameters.
pub fn read(header: &str) -> Option<(String, String)> {
    let rest = header.strip_prefix("attachment; filename=\"")?;
    let (ascii, encoded) = rest.split_once("\"; filename*=UTF-8''")?;
    let is_plain = |byte: u8| (b' '..=b'~').contains(&byte) && !b"\"\\%".contains(&byte);
    if !ascii.bytes().all(is_plain) {
        return None;
    }
    let mut bytes = Vec::new();
    let mut left = encoded.bytes();
    while let Some(byte) = left.next() {
        bytes.push(match byte {
            b'%' => {
                let digits = [left.next()?, left.next()?];
                u8::from_str_radix(std::str::from_utf8(&digits).ok()?, 16).ok()?
            }
            b' ' | b';' | b'"' | b'\'' | b',' | b'*' | 0..=31 | 127.. => return None,
            other => other,
        });
    }
    Some((ascii.to_owned(), String::from_utf8(bytes).ok()?))
}

/// What must hold of the header `header` a name was made into, and of what is
/// left of the name, `clean`.
pub fn check(header: &str, clean: Option<&str>) {
    let Some(clean) = clean else {
        assert_eq!(header, "attachment");
        return;
    };
    assert!(!clean.is_empty() && clean.len() <= 255);
    assert!(
        !clean.contains([
            '/', '\\', '"', '*', ':', '<', '>', '?', '|', '\r', '\n', '\0'
        ]),
        "{clean:?}"
    );
    assert!(!clean.starts_with('.') && !clean.ends_with(['.', ' ']));
    assert!(!clean.contains("  ") && !clean.contains(" ."), "{clean:?}");
    let (ascii, encoded) = read(header).unwrap_or_else(|| panic!("{header}"));
    assert_eq!(encoded, clean);
    assert_eq!(ascii.chars().count(), clean.chars().count());
}
