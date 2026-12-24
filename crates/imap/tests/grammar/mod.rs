//! The grammar of an answer as a client reads it, for those the codec does
//! not read: it takes a structure of eight levels at most, no byte a string
//! may not have, and no extension it does not know.

#![allow(dead_code, reason = "each user takes what it needs of it")]

/// Where the first response of `bytes` ends, its literals included.
pub fn end_of_response(bytes: &[u8]) -> Option<usize> {
    let mut end = 0;
    loop {
        end += 2 + bytes[end..].windows(2).position(|pair| pair == b"\r\n")?;
        let line = bytes[..end - 2].strip_suffix(b"}");
        let length = line.and_then(|line| {
            let start = line.iter().rposition(|&byte| byte == b'{')?;
            std::str::from_utf8(&line[start + 1..])
                .ok()?
                .parse::<usize>()
                .ok()
        });
        let Some(length) = length else {
            return Some(end);
        };
        end += length;
        if bytes.len() < end {
            return None;
        }
    }
}

/// Reads one value of an answer: a list, a string or an atom. Gives what
/// follows it.
pub fn value(text: &[u8]) -> &[u8] {
    match text.first().expect("a value") {
        b'(' => {
            let mut rest = &text[1..];
            loop {
                rest = rest.strip_prefix(b" ").unwrap_or(rest);
                if let Some(after) = rest.strip_prefix(b")") {
                    return after;
                }
                rest = value(rest);
            }
        }
        b'"' => {
            let mut at = 1;
            while text[at] != b'"' {
                assert!(matches!(text[at], b' '..=b'~'), "{}", text.escape_ascii());
                at += if text[at] == b'\\' { 2 } else { 1 };
            }
            &text[at + 1..]
        }
        b'{' => {
            let end = text.windows(3).position(|three| three == b"}\r\n");
            let end = end.expect("a length");
            let length = std::str::from_utf8(&text[1..end]).expect("digits");
            &text[end + 3 + length.parse::<usize>().expect("a length")..]
        }
        _ => {
            let is_atom = |byte: &&u8| byte.is_ascii_alphanumeric();
            let length = text.iter().take_while(is_atom).count();
            assert!(length > 0, "{}", text[..text.len().min(99)].escape_ascii());
            &text[length..]
        }
    }
}

/// Fails unless `text` is the three items of a description, each one value.
pub fn assert_describes(text: &[u8]) {
    let mut rest = text;
    for item in [" ENVELOPE ", " BODY ", " BODYSTRUCTURE "] {
        let start = rest.strip_prefix(item.as_bytes());
        rest = value(start.unwrap_or_else(|| panic!("no{item}")));
    }
    assert!(rest.is_empty(), "{}", rest.escape_ascii());
}
