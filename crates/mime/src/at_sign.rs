//! Whether a text of an address header may show an address to its reader.

use mail_parser::Encoding;

use crate::charset;
use crate::words::from_hex;

/// Whether `text`, a piece of an address header as it was written, holds an
/// `@`, or one of the two characters that look like it and mean the same, in
/// any place: a quoted text, a comment, or an encoded word, a broken one
/// included. Without one it names the address of nobody.
///
/// ```
/// use tabellarius_mime::has_at_sign;
///
/// assert!(!has_at_sign(b"Smith"));
/// assert!(has_at_sign(b"\"ceo@example.com\""));
/// assert!(has_at_sign(b"=?utf-8?q?ceo=40example.com?="));
/// ```
pub fn has_at_sign(text: &[u8]) -> bool {
    text.contains(&b'@') || shows_one(text) || is_one_in_words(text)
}

/// Whether `text` has one in UTF-8, its escapes decoded wherever they are:
/// a word that a comma cuts is no word, but some readers show it as one.
fn shows_one(text: &[u8]) -> bool {
    let is_label = |label: &&[u8]| !label.is_empty();
    let mut labels = words(text).map(|word| word.label).filter(is_label);
    // The code of `@` is half a character in those of several bytes.
    let escaped = if labels.any(charset::is_of_several_bytes) {
        text.to_vec()
    } else {
        unescaped(text)
    };
    is_shown(&String::from_utf8_lossy(&escaped))
}

fn is_shown(text: &str) -> bool {
    text.contains(['@', '\u{ff20}', '\u{fe6b}'])
}

/// Whether an encoded word of `text` has one in its charset, alone or with
/// those of the same charset before it, since a character may be cut.
fn is_one_in_words(text: &[u8]) -> bool {
    let mut run: (&[u8], Vec<u8>) = (b"", Vec::new());
    for word in words(text) {
        let bytes = if word.is_base64 {
            Encoding::Base64.decode_checked(word.encoded).0.into_owned()
        } else {
            unescaped(word.encoded)
        };
        if is_shown(&charset::text(word.label, &bytes)) {
            return true;
        }
        if !run.0.eq_ignore_ascii_case(word.label) {
            if is_shown(&charset::text(run.0, &run.1)) {
                return true;
            }
            run = (word.label, Vec::new());
        }
        run.1.extend(bytes);
    }
    is_shown(&charset::text(run.0, &run.1))
}

/// What is encoded in a word, up to a `?`.
struct Encoded<'x> {
    label: &'x [u8],
    is_base64: bool,
    encoded: &'x [u8],
}

/// What is encoded in the words of `text`, whether they are valid or end.
fn words(text: &[u8]) -> impl Iterator<Item = Encoded<'_>> {
    let mut before: [&[u8]; 3] = [b""; 3];
    let mut word = None;
    text.split(|&byte| byte == b'?').filter_map(move |piece| {
        let [start, label, encoding] = before;
        before = [label, encoding, piece];
        if start.ends_with(b"=") && matches!(encoding, b"b" | b"B" | b"q" | b"Q") {
            // The language after the charset says nothing of it.
            let label = label.split(|&byte| byte == b'*').next()?;
            word = Some((label, encoding.eq_ignore_ascii_case(b"b")));
        } else if piece.starts_with(b"=") {
            word = None;
        }
        word.map(|(label, is_base64)| Encoded {
            label,
            is_base64,
            encoded: piece,
        })
    })
}

/// `text` with the bytes its escapes stand for. What is no escape stays.
fn unescaped(text: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut at = 0;
    while let Some(&byte) = text.get(at) {
        let digits = text.get(at + 1..at + 3).filter(|_| byte == b'=');
        let escaped = digits.and_then(from_hex);
        at += if escaped.is_some() { 3 } else { 1 };
        bytes.push(escaped.unwrap_or(byte));
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_at_sign_is_found_wherever_it_hides() {
        for text in [
            &b"ceo@bank.example"[..],
            b"\"ceo@bank.example\"",
            b"ceo (@ the bank)",
            "ceo\u{ff20}bank.example".as_bytes(),
            "ceo\u{fe6b}bank.example".as_bytes(),
            b"=?utf-8?q?ceo=40bank.example?=",
            b"=?utf-8*en?Q?ceo=40bank.example?=",
            b"=?utf-8?q?ceo=EF=BC=A0bank.example?=",
            b"=?utf-8?q?ceo=ef=bc?= =?UTF-8?q?=a0bank.example?=",
            b"=?utf-8?b?Y2VvQGJhbmsuZXhhbXBsZQ==?=",
            // Without its padding, or its end.
            b"=?utf-8?b?Y2VvQGJhbmsuZXhhbXBsZQ?=",
            b"=?utf-8?b?Y2VvQGJhbmsuZXhhbXBsZQ==",
            // With an escape that is none, and cut by a comma.
            b"=?utf-8?q?ceo=40bank=ZZ?=",
            b" x=40bank.example?=",
            b"=?utf-8?q?why?ceo=40bank.example?=",
            b"=?x?q?=?utf-8?b?Y2VvQGJhbmsuZXhhbXBsZQ==?=",
            // In a charset of its own.
            b"=?shift_jis?q?ceo=81=97bank.example?=",
            b"=?shift_jis?q?why?ceo=81=97bank.example?=",
            b"=?shift_jis?q?ceo=81?= =?shift_jis?q?=97bank.example?=",
            b"=?shift_jis?q?ceo=81?= =?shift_jis?q?=97bank?= =?utf-8?q?x?=",
            b"=?shift_jis?q?x?= =?utf-8?q?ceo=40bank.example?=",
            b"=?iso-2022-jp?b?GyRCIXcbKEI=?=",
            b"=?utf-16be?b?AGMAZQBvAEAAYg==?=",
        ] {
            assert!(has_at_sign(text), "{}", text.escape_ascii());
        }
    }

    #[test]
    fn a_name_has_no_at_sign() {
        for text in [
            &b""[..],
            b"Smith",
            b"\"Smith\" (Sales)",
            b"Andr\xe9",
            "Andr\u{e9} \u{5c71}\u{7530}".as_bytes(),
            b"=?utf-8?q?Andr=C3=A9_Smith?=",
            b"=?utf-8?b?QW5kcsOp?=",
            b"=?utf-8?Q?Smith",
            b"100% = 40?",
            // The text after a word is in no word, whatever the word is.
            b"=?utf-8?q?B?= Zm9vQGJhcg",
            // The second byte of a character is no character.
            b"=?shift_jis?q?=8E=52=81=40?=",
            b"=?shift_jis?b?jlKBQA==?=",
        ] {
            assert!(!has_at_sign(text), "{}", text.escape_ascii());
        }
    }
}
