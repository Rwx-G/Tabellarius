//! The tokens of CSS Syntax Level 3, section 4.
//!
//! One thing differs: a comment gives no token, as there, but the tokens on
//! its two sides are not told from tokens that touch. No rule here needs it.

use std::borrow::Cow;

/// What a browser puts for a character it cannot take.
const REPLACEMENT: char = '\u{FFFD}';

/// A token, its escapes decoded.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Token<'x> {
    Ident(Cow<'x, str>),
    /// The name before the parenthesis, which belongs to the token.
    Function(Cow<'x, str>),
    AtKeyword(Cow<'x, str>),
    /// The text after `#`, and whether it may be an id.
    Hash(Cow<'x, str>, bool),
    Text(Cow<'x, str>),
    BadText,
    Url(Cow<'x, str>),
    BadUrl,
    /// A number as written.
    Number(&'x str),
    Percentage(&'x str),
    /// A number as written, and its unit.
    Dimension(&'x str, Cow<'x, str>),
    Space,
    /// `<!--` and `-->`, which a sheet may have around it.
    Cdo,
    Cdc,
    Colon,
    Semicolon,
    Comma,
    /// `(`, `[` or `{`.
    Open(char),
    /// `)`, `]` or `}`.
    Close(char),
    Delim(char),
}

impl Token<'_> {
    /// What ends the block this token starts.
    pub(crate) fn closer(&self) -> Option<char> {
        match self {
            Self::Function(_) | Self::Open('(') => Some(')'),
            Self::Open('[') => Some(']'),
            Self::Open('{') => Some('}'),
            _ => None,
        }
    }

    pub(crate) fn is_ident(&self, name: &str) -> bool {
        matches!(self, Self::Ident(ident) if ident.eq_ignore_ascii_case(name))
    }
}

/// The place after the bracket that opens at `at`, or after that one token.
pub(crate) fn past(tokens: &[Token<'_>], at: usize) -> usize {
    let mut open = Vec::new();
    for (at, token) in tokens.iter().enumerate().skip(at) {
        if let Some(closer) = token.closer() {
            open.push(closer);
        } else if matches!(token, Token::Close(closer) if open.last() == Some(closer)) {
            open.pop();
        }
        if open.is_empty() {
            return at + 1;
        }
    }
    tokens.len()
}

/// `tokens` without the spaces at both ends.
pub(crate) fn trimmed<'t, 'x>(mut tokens: &'t [Token<'x>]) -> &'t [Token<'x>] {
    while let [Token::Space, rest @ ..] | [rest @ .., Token::Space] = tokens {
        tokens = rest;
    }
    tokens
}

/// `tokens` cut at each comma that is in no bracket.
pub(crate) fn parted<'t, 'x>(tokens: &'t [Token<'x>]) -> Vec<&'t [Token<'x>]> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut at = 0;
    while at < tokens.len() {
        if tokens[at] == Token::Comma {
            parts.push(&tokens[start..at]);
            start = at + 1;
        }
        at = past(tokens, at);
    }
    parts.push(&tokens[start..]);
    parts
}

/// The tokens of a text, one after the other.
#[derive(Clone)]
pub(crate) struct Tokens<'x> {
    text: &'x str,
    at: usize,
}

const fn is_newline(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r' | b'\x0c')
}

const fn is_space(byte: u8) -> bool {
    is_newline(byte) || matches!(byte, b'\t' | b' ')
}

/// Whether a name may start with this byte, or with the character it starts.
/// NUL is read as U+FFFD, which may.
const fn starts_name(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte >= 0x80 || byte == 0
}

const fn is_in_name(byte: u8) -> bool {
    starts_name(byte) || byte.is_ascii_digit() || byte == b'-'
}

const fn is_not_printable(byte: u8) -> bool {
    matches!(byte, 0x01..=0x08 | 0x0b | 0x0e..=0x1f | 0x7f)
}

impl<'x> Tokens<'x> {
    pub(crate) fn new(text: &'x str) -> Self {
        Self { text, at: 0 }
    }

    fn byte(&self, at: usize) -> Option<u8> {
        self.text.as_bytes().get(at).copied()
    }

    fn is_escape(&self, at: usize) -> bool {
        self.byte(at) == Some(b'\\') && !self.byte(at + 1).is_some_and(is_newline)
    }

    fn is_name_start(&self, at: usize) -> bool {
        match self.byte(at) {
            Some(b'-') => {
                self.byte(at + 1)
                    .is_some_and(|byte| starts_name(byte) || byte == b'-')
                    || self.is_escape(at + 1)
            }
            Some(b'\\') => self.is_escape(at),
            Some(byte) => starts_name(byte),
            None => false,
        }
    }

    fn is_number_start(&self, at: usize) -> bool {
        let is_digit = |at: usize| self.byte(at).is_some_and(|byte| byte.is_ascii_digit());
        let at = match self.byte(at) {
            Some(b'+' | b'-') => at + 1,
            _ => at,
        };
        is_digit(at) || (self.byte(at) == Some(b'.') && is_digit(at + 1))
    }

    /// The character here, once read. Nothing at the end.
    fn character(&mut self) -> Option<char> {
        let character = self.text[self.at..].chars().next()?;
        self.at += character.len_utf8();
        Some(if character == '\0' {
            REPLACEMENT
        } else {
            character
        })
    }

    fn skip_newline(&mut self) {
        self.at += if self.text[self.at..].starts_with("\r\n") {
            2
        } else {
            1
        };
    }

    fn skip_spaces(&mut self) {
        while self.byte(self.at).is_some_and(is_space) {
            self.at += 1;
        }
    }

    /// The character an escape stands for, after its `\`.
    fn escaped(&mut self) -> char {
        let digits = self.text.as_bytes()[self.at..]
            .iter()
            .take(6)
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        if digits == 0 {
            return self.character().unwrap_or(REPLACEMENT);
        }
        let digits = &self.text[self.at..self.at + digits];
        self.at += digits.len();
        if self.byte(self.at).is_some_and(is_newline) {
            self.skip_newline();
        } else if self.byte(self.at).is_some_and(is_space) {
            self.at += 1;
        }
        u32::from_str_radix(digits, 16)
            .ok()
            .and_then(char::from_u32)
            .filter(|&character| character != '\0')
            .unwrap_or(REPLACEMENT)
    }

    /// The name that starts here, maybe empty.
    fn name(&mut self) -> Cow<'x, str> {
        let start = self.at;
        let plain = self.text.as_bytes()[start..]
            .iter()
            .take_while(|&&byte| is_in_name(byte) && byte != 0)
            .count();
        self.at += plain;
        let mut name = Cow::Borrowed(&self.text[start..self.at]);
        loop {
            if self.is_escape(self.at) {
                self.at += 1;
                let character = self.escaped();
                name.to_mut().push(character);
            } else if self.byte(self.at).is_some_and(is_in_name) {
                if let Some(character) = self.character() {
                    name.to_mut().push(character);
                }
            } else {
                return name;
            }
        }
    }

    fn number(&mut self) -> Token<'x> {
        let start = self.at;
        let digits = |tokens: &mut Self| {
            while tokens.byte(tokens.at).is_some_and(|b| b.is_ascii_digit()) {
                tokens.at += 1;
            }
        };
        if matches!(self.byte(self.at), Some(b'+' | b'-')) {
            self.at += 1;
        }
        digits(self);
        if self.byte(self.at) == Some(b'.')
            && self.byte(self.at + 1).is_some_and(|b| b.is_ascii_digit())
        {
            self.at += 1;
            digits(self);
        }
        if matches!(self.byte(self.at), Some(b'e' | b'E')) {
            let sign = usize::from(matches!(self.byte(self.at + 1), Some(b'+' | b'-')));
            if self
                .byte(self.at + 1 + sign)
                .is_some_and(|b| b.is_ascii_digit())
            {
                self.at += 1 + sign;
                digits(self);
            }
        }
        let number = &self.text[start..self.at];
        if self.is_name_start(self.at) {
            return Token::Dimension(number, self.name());
        }
        if self.byte(self.at) == Some(b'%') {
            self.at += 1;
            return Token::Percentage(number);
        }
        Token::Number(number)
    }

    fn name_like(&mut self) -> Token<'x> {
        let name = self.name();
        if self.byte(self.at) != Some(b'(') {
            return Token::Ident(name);
        }
        self.at += 1;
        if !name.eq_ignore_ascii_case("url") {
            return Token::Function(name);
        }
        let after = self.at;
        self.skip_spaces();
        if matches!(self.byte(self.at), Some(b'"' | b'\'')) {
            self.at = after;
            return Token::Function(name);
        }
        self.url()
    }

    /// The rest of a `url(` without quotes.
    fn url(&mut self) -> Token<'x> {
        let start = self.at;
        let mut url: Option<String> = None;
        let ended = |url: Option<String>, end: usize, text: &'x str| {
            Token::Url(url.map_or(Cow::Borrowed(&text[start..end]), Cow::Owned))
        };
        loop {
            let end = self.at;
            match self.byte(self.at) {
                None => return ended(url, end, self.text),
                Some(b')') => {
                    self.at += 1;
                    return ended(url, end, self.text);
                }
                Some(byte) if is_space(byte) => {
                    self.skip_spaces();
                    match self.byte(self.at) {
                        None => {}
                        Some(b')') => self.at += 1,
                        Some(_) => return self.bad_url(),
                    }
                    return ended(url, end, self.text);
                }
                Some(b'"' | b'\'' | b'(') => return self.bad_url(),
                Some(byte) if is_not_printable(byte) => return self.bad_url(),
                Some(b'\\') if !self.is_escape(self.at) => return self.bad_url(),
                Some(byte) => {
                    let character = if byte == b'\\' {
                        self.at += 1;
                        Some(self.escaped())
                    } else {
                        self.character()
                    };
                    if matches!(byte, b'\\' | 0) && url.is_none() {
                        url = Some(self.text[start..end].to_owned());
                    }
                    if let Some(url) = &mut url {
                        url.extend(character);
                    }
                }
            }
        }
    }

    fn bad_url(&mut self) -> Token<'x> {
        loop {
            if self.is_escape(self.at) {
                self.at += 1;
                self.escaped();
                continue;
            }
            match self.character() {
                None | Some(')') => return Token::BadUrl,
                Some(_) => {}
            }
        }
    }

    /// The string whose quote was just read.
    fn text(&mut self, quote: u8) -> Token<'x> {
        let start = self.at;
        let mut text: Option<String> = None;
        loop {
            let end = self.at;
            let borrowed = &self.text[start..end];
            let ended = |text: Option<String>| {
                Token::Text(text.map_or(Cow::Borrowed(borrowed), Cow::Owned))
            };
            match self.byte(self.at) {
                None => return ended(text),
                Some(byte) if byte == quote => {
                    self.at += 1;
                    return ended(text);
                }
                Some(byte) if is_newline(byte) => return Token::BadText,
                Some(b'\\') => {
                    self.at += 1;
                    let text = text.get_or_insert_with(|| borrowed.to_owned());
                    if self.byte(self.at).is_some_and(is_newline) {
                        self.skip_newline();
                    } else if self.byte(self.at).is_some() {
                        text.push(self.escaped());
                    }
                }
                Some(byte) => {
                    let character = self.character();
                    if byte == 0 && text.is_none() {
                        text = Some(borrowed.to_owned());
                    }
                    if let Some(text) = &mut text {
                        text.extend(character);
                    }
                }
            }
        }
    }

    fn skip_comments(&mut self) {
        while self.text[self.at..].starts_with("/*") {
            self.at = self.text[self.at + 2..]
                .find("*/")
                .map_or(self.text.len(), |end| self.at + 2 + end + 2);
        }
    }
}

impl<'x> Iterator for Tokens<'x> {
    type Item = Token<'x>;

    fn next(&mut self) -> Option<Token<'x>> {
        self.skip_comments();
        let byte = self.byte(self.at)?;
        let rest = &self.text[self.at..];
        if is_space(byte) {
            self.skip_spaces();
            return Some(Token::Space);
        }
        if self.is_number_start(self.at) {
            return Some(self.number());
        }
        if rest.starts_with("-->") {
            self.at += 3;
            return Some(Token::Cdc);
        }
        if self.is_name_start(self.at) {
            return Some(self.name_like());
        }
        if rest.starts_with("<!--") {
            self.at += 4;
            return Some(Token::Cdo);
        }
        self.at += 1;
        Some(match byte {
            b'"' | b'\'' => self.text(byte),
            b'#' if self.byte(self.at).is_some_and(is_in_name) || self.is_escape(self.at) => {
                let is_id = self.is_name_start(self.at);
                Token::Hash(self.name(), is_id)
            }
            b'@' if self.is_name_start(self.at) => Token::AtKeyword(self.name()),
            b':' => Token::Colon,
            b';' => Token::Semicolon,
            b',' => Token::Comma,
            b'(' | b'[' | b'{' => Token::Open(char::from(byte)),
            b')' | b']' | b'}' => Token::Close(char::from(byte)),
            // Any other character starts a name.
            _ => Token::Delim(char::from(byte)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(text: &str) -> Vec<Token<'_>> {
        Tokens::new(text).collect()
    }

    fn ident(name: &str) -> Token<'_> {
        Token::Ident(name.into())
    }

    #[test]
    fn names_have_their_escapes_decoded() {
        for text in [
            "expression",
            "\\65xpression",
            "\\65 xpression",
            "\\000065xpression",
            "ex\\70\r\nression",
            "\\65\u{c}xpression",
        ] {
            assert_eq!(tokens(text), [ident("expression")], "{text:?}");
        }
        assert_eq!(tokens("a\\"), [ident("a\u{FFFD}")]);
        assert_eq!(tokens("\\0 a\0"), [ident("\u{FFFD}a\u{FFFD}")]);
        assert_eq!(tokens("\\110000 \\d800 "), [ident("\u{FFFD}\u{FFFD}")]);
        assert_eq!(
            tokens("a\\\nb"),
            [ident("a"), Token::Delim('\\'), Token::Space, ident("b")]
        );
        assert_eq!(tokens("--x"), [ident("--x")]);
        assert_eq!(tokens("-\\31"), [ident("-1")]);
    }

    #[test]
    fn a_comment_ends_a_name_and_gives_nothing() {
        assert_eq!(tokens("ja/**/va"), [ident("ja"), ident("va")]);
        assert_eq!(tokens("a/* b"), [ident("a")]);
        assert_eq!(tokens("/*/**/a"), [ident("a")]);
        assert_eq!(tokens("u/**/rl(a)").len(), 4);
    }

    #[test]
    fn numbers_keep_what_is_written() {
        assert_eq!(
            tokens("+.5e-3px"),
            [Token::Dimension("+.5e-3", "px".into())]
        );
        assert_eq!(tokens("1e"), [Token::Dimension("1", "e".into())]);
        assert_eq!(tokens("50%"), [Token::Percentage("50")]);
        assert_eq!(
            tokens("1.a"),
            [Token::Number("1"), Token::Delim('.'), ident("a")]
        );
        assert_eq!(tokens("-->"), [Token::Cdc]);
        assert_eq!(tokens("-1"), [Token::Number("-1")]);
    }

    #[test]
    fn urls_end_where_a_browser_ends_them() {
        assert_eq!(tokens("url( a\\)b )"), [Token::Url("a)b".into())]);
        assert_eq!(tokens("URL(a"), [Token::Url("a".into())]);
        assert_eq!(tokens("u\\72l(a)"), [Token::Url("a".into())]);
        assert_eq!(tokens("url()"), [Token::Url("".into())]);
        assert_eq!(tokens("url(a b\\))c"), [Token::BadUrl, ident("c")]);
        assert_eq!(tokens("url(a'b)c"), [Token::BadUrl, ident("c")]);
        assert_eq!(
            tokens("url( 'a')"),
            [
                Token::Function("url".into()),
                Token::Space,
                Token::Text("a".into()),
                Token::Close(')')
            ]
        );
    }

    #[test]
    fn strings_end_where_a_browser_ends_them() {
        assert_eq!(tokens("'a\\'b"), [Token::Text("a'b".into())]);
        assert_eq!(tokens("'a\\\r\nb'"), [Token::Text("ab".into())]);
        assert_eq!(tokens("'a\\"), [Token::Text("a".into())]);
        assert_eq!(tokens("'a\nb"), [Token::BadText, Token::Space, ident("b")]);
        assert_eq!(tokens("\"</style>\""), [Token::Text("</style>".into())]);
    }

    #[test]
    fn a_hash_says_whether_it_is_an_id() {
        assert_eq!(tokens("#a"), [Token::Hash("a".into(), true)]);
        assert_eq!(tokens("#0a"), [Token::Hash("0a".into(), false)]);
        assert_eq!(tokens("# a"), [Token::Delim('#'), Token::Space, ident("a")]);
    }
}
