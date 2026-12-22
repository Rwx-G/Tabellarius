//! The little JSON and base64 the spike needs, written by hand: the spike
//! may depend on the four Stack crates only.

/// A JSON string literal, quotes included.
pub fn string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// A JSON string literal, or `null`.
pub fn opt_string(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_string(), string)
}

/// A JSON array of string literals.
pub fn strings<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let items: Vec<String> = values.into_iter().map(string).collect();
    format!("[{}]", items.join(","))
}

/// The value of string member `key` in a JSON line this spike wrote. Values
/// the spike writes never hold an escaped quote, so the first unescaped
/// quote ends the value.
pub fn member<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("\"{key}\":\"");
    let start = line.find(&marker)? + marker.len();
    let len = line[start..].find('"')?;
    Some(&line[start..start + len])
}

/// The raw token of member `key` (a number, `null`, `true` or `false`) in
/// a JSON line this spike wrote; keys are unique within each line.
pub fn token<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("\"{key}\":");
    let start = line.find(&marker)? + marker.len();
    let len = line[start..].find([',', '}'])?;
    Some(&line[start..start + len])
}

/// Standard base64 with padding (RFC 4648, Section 4).
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (index, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }

    #[test]
    fn token_reads_numbers_and_null() {
        let line = "{\"a\":{\"max_parts\":5},\"parts\":12,\"first\":null}";
        assert_eq!(token(line, "parts"), Some("12"));
        assert_eq!(token(line, "max_parts"), Some("5"));
        assert_eq!(token(line, "first"), Some("null"));
        assert_eq!(token(line, "absent"), None);
    }

    #[test]
    fn member_reads_back_a_written_string() {
        let line = format!("{{\"a\":{},\"b\":{}}}", string("x.test."), string("TXT"));
        assert_eq!(member(&line, "a"), Some("x.test."));
        assert_eq!(member(&line, "b"), Some("TXT"));
        assert_eq!(member(&line, "c"), None);
    }

    #[test]
    fn string_escapes_controls_and_quotes() {
        assert_eq!(string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }
}
