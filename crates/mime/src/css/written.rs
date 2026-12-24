//! Tokens written so that they are read as the same ones.
//!
//! No `<` is ever written, so no text of ours ends a `<style>` element or
//! starts a comment of HTML.

use std::fmt::Write;

use super::tokens::Token;

/// `character` as an escape that says its number.
fn escape(character: char, out: &mut String) {
    // Writing to a string does not fail.
    let _ = write!(out, "\\{:x} ", u32::from(character));
}

/// The inside of a name. `starts` says whether the name starts here.
fn name(text: &str, starts: bool, out: &mut String) {
    if starts && text == "-" {
        out.push_str("\\-");
        return;
    }
    for (at, character) in text.chars().enumerate() {
        let is_first_digit =
            starts && character.is_ascii_digit() && (at == 0 || (at == 1 && text.starts_with('-')));
        match character {
            _ if is_first_digit => escape(character, out),
            '-' | '_' => out.push(character),
            _ if character.is_ascii_alphanumeric() || !character.is_ascii() => out.push(character),
            _ => escape(character, out),
        }
    }
}

pub(crate) fn ident(text: &str, out: &mut String) {
    name(text, true, out);
}

pub(crate) fn string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' | '\\' | '<' => escape(character, out),
            _ if character.is_ascii_control() => escape(character, out),
            _ => out.push(character),
        }
    }
    out.push('"');
}

/// A URL, in quotes.
pub(crate) fn url(url: &str, out: &mut String) {
    out.push_str("url(");
    string(url, out);
    out.push(')');
}

fn dimension(number: &str, unit: &str, out: &mut String) {
    out.push_str(number);
    // `1e3` is a number.
    let is_exponent = unit
        .strip_prefix(['e', 'E'])
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-')));
    let mut rest = unit.chars();
    match rest.next() {
        Some(first) if is_exponent => {
            escape(first, out);
            name(rest.as_str(), false, out);
        }
        _ => ident(unit, out),
    }
}

/// Writes `token`. What is no part of a value gives nothing: the values are
/// checked before.
pub(crate) fn token(token: &Token<'_>, out: &mut String) {
    match token {
        Token::Ident(text) => ident(text, out),
        Token::Function(text) => {
            ident(text, out);
            out.push('(');
        }
        Token::Hash(text, is_id) => {
            out.push('#');
            name(text, *is_id, out);
        }
        Token::Text(text) => string(text, out),
        Token::Url(text) => url(text, out),
        Token::Number(number) => out.push_str(number),
        Token::Percentage(number) => {
            out.push_str(number);
            out.push('%');
        }
        Token::Dimension(number, unit) => dimension(number, unit, out),
        Token::Space => out.push(' '),
        Token::Colon => out.push(':'),
        Token::Comma => out.push(','),
        Token::Open(character) | Token::Close(character) => out.push(*character),
        Token::Delim(character) if *character != '<' && *character != '\\' => {
            out.push(*character);
        }
        Token::Delim(_)
        | Token::AtKeyword(_)
        | Token::BadText
        | Token::BadUrl
        | Token::Cdo
        | Token::Cdc
        | Token::Semicolon => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::Choice;
    use crate::css::tokens::Tokens;

    const PIECES: &[&[u8]] = &[
        b"a",
        b"e",
        b"E",
        b"-",
        b"--",
        b"0",
        b"9",
        b"\"",
        b"'",
        b"\\",
        b"\n",
        b"\r",
        b"\x0c",
        b" ",
        b"(",
        b")",
        b"<",
        b"</style>",
        b"<!--",
        b"-->",
        b"*/",
        b"/*",
        b";",
        b"}",
        b"{",
        b"\x01",
        b"\x7f",
        "\u{e9}".as_bytes(),
        "\u{FFFD}".as_bytes(),
        b"url(",
        b"%",
        b"#",
        b"+",
    ];

    /// Every kind of token that holds a text, whatever the text, is read as it
    /// was written.
    #[test]
    fn what_is_written_is_read_as_the_same_token() {
        let mut choice = Choice(0x5eed_0406);
        for _ in 0..200_000 {
            let text = String::from_utf8(choice.row(PIECES, 5)).expect("pieces of UTF-8");
            let mut wanted = vec![Token::Text(text.as_str().into())];
            if !text.is_empty() {
                wanted.extend([
                    Token::Ident(text.as_str().into()),
                    Token::Function(text.as_str().into()),
                    Token::Dimension("1", text.as_str().into()),
                    Token::Dimension("-.5e3", text.as_str().into()),
                    Token::Hash(text.as_str().into(), true),
                ]);
            }
            for wanted in wanted {
                let mut written = String::new();
                token(&wanted, &mut written);
                assert!(!written.contains('<'), "{written}");
                assert_eq!(
                    Tokens::new(&written).collect::<Vec<_>>(),
                    [wanted],
                    "{written}"
                );
            }
            let mut written = String::new();
            url(&text, &mut written);
            let read: Vec<_> = Tokens::new(&written).collect();
            assert_eq!(read[1], Token::Text(text.as_str().into()), "{written}");
            assert_eq!(read.len(), 3, "{written}");
        }
    }

    #[test]
    fn a_color_that_is_no_id_stays_as_it_is() {
        let mut written = String::new();
        token(&Token::Hash("0a0a0a".into(), false), &mut written);
        assert_eq!(written, "#0a0a0a");
    }
}
