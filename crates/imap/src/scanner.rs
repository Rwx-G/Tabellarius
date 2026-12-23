//! Reads the tokens of a command the receiver gave whole.

use imap_types::utils::indicators::{is_astring_char, is_atom_char};
use tabellarius_types::limits::IMAP_TAG_MAX_BYTES;
use zeroize::Zeroizing;

/// What is left to read of a command. Each method takes one token, or nothing
/// at all when another one comes.
#[derive(Clone, Copy)]
pub(crate) struct Scanner<'a>(&'a [u8]);

/// The start of a command: what the server answers to, and what it is asked.
pub(crate) struct Head<'a> {
    pub(crate) tag: &'a str,
    /// In the case the peer wrote it in.
    pub(crate) name: &'a str,
    /// What follows the name.
    pub(crate) arguments: Scanner<'a>,
}

impl Head<'_> {
    pub(crate) fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

impl<'a> Scanner<'a> {
    pub(crate) fn new(command: &'a [u8]) -> Self {
        Self(command)
    }

    /// The tag and the name of a command, be it whole or not. A command
    /// without a name has an empty one, and one whose tag is longer than
    /// [`IMAP_TAG_MAX_BYTES`] is no command.
    pub(crate) fn head(mut self) -> Option<Head<'a>> {
        let tag = self.word(|byte| is_astring_char(byte) && byte != b'+')?;
        if tag.len() > IMAP_TAG_MAX_BYTES {
            return None;
        }
        self.byte(b' ')?;
        let name = self.word(is_atom_char).unwrap_or_default();
        Some(Head {
            tag,
            name,
            arguments: self,
        })
    }

    pub(crate) fn space(&mut self) -> Option<()> {
        self.byte(b' ')
    }

    /// The end of the command.
    pub(crate) fn end(&self) -> Option<()> {
        (self.0 == b"\r\n").then_some(())
    }

    pub(crate) fn atom(&mut self) -> Option<&'a str> {
        self.word(is_atom_char)
    }

    /// Everything up to the end of the line, which is that of the command.
    pub(crate) fn rest(self) -> Option<&'a [u8]> {
        self.0.strip_suffix(b"\r\n")
    }

    /// The content of an `astring` of RFC 3501: an atom, a quoted string or a
    /// literal. A quoted string may hold bytes past ASCII, as RFC 9051 has
    /// it.
    pub(crate) fn astring(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        match self.0.first()? {
            b'"' => self.quoted(),
            b'{' => self.literal().map(|content| content.to_vec().into()),
            _ => self
                .word(is_astring_char)
                .map(|atom| atom.as_bytes().to_vec().into()),
        }
    }

    /// Whether more than `limit` values follow, atoms or strings, on one level
    /// of parentheses or none. Nothing is copied: this comes before what makes
    /// something of each.
    pub(crate) fn has_more_values_than(mut self, limit: usize) -> bool {
        let mut values = 0;
        while values <= limit {
            let read = match self.0.first() {
                Some(b' ' | b'(') => {
                    self.0 = &self.0[1..];
                    continue;
                }
                Some(b'"') => self.skip_quoted(),
                Some(b'{') => self.literal().map(|_| ()),
                _ => self.atom().map(|_| ()),
            };
            if read.is_none() {
                return false;
            }
            values += 1;
        }
        true
    }

    fn skip_quoted(&mut self) -> Option<()> {
        let mut bytes = self.0.strip_prefix(b"\"")?.iter();
        loop {
            match bytes.next()? {
                b'"' => break,
                b'\\' => drop(bytes.next()?),
                _ => {}
            }
        }
        self.0 = bytes.as_slice();
        Some(())
    }

    fn quoted(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let mut bytes = self.0.strip_prefix(b"\"")?.iter();
        // Not longer, so that it never grows and leaves its bytes behind.
        let mut content = Zeroizing::new(Vec::with_capacity(bytes.len()));
        loop {
            match bytes.next()? {
                b'"' => break,
                b'\\' => match bytes.next()? {
                    &escaped @ (b'"' | b'\\') => content.push(escaped),
                    _ => return None,
                },
                b'\0' | b'\r' | b'\n' => return None,
                &byte => content.push(byte),
            }
        }
        self.0 = bytes.as_slice();
        Some(content)
    }

    fn literal(&mut self) -> Option<&'a [u8]> {
        let mut scanner = Self(self.0.strip_prefix(b"{")?);
        let length = scanner.word(|byte| byte.is_ascii_digit())?.parse().ok()?;
        // Whether the peer waited changes nothing any more.
        let _ = scanner.byte(b'+');
        let content = scanner.0.strip_prefix(b"}\r\n")?;
        let (content, rest) = content.split_at_checked(length)?;
        if content.contains(&b'\0') {
            return None;
        }
        self.0 = rest;
        Some(content)
    }

    fn byte(&mut self, expected: u8) -> Option<()> {
        self.0 = self.0.strip_prefix(&[expected])?;
        Some(())
    }

    /// One byte at least of those that are `allowed`, which are all ASCII.
    fn word(&mut self, allowed: impl Fn(u8) -> bool) -> Option<&'a str> {
        let length = self.0.iter().take_while(|&&byte| allowed(byte)).count();
        let (word, rest) = self.0.split_at(length);
        let word = std::str::from_utf8(word)
            .ok()
            .filter(|word| !word.is_empty())?;
        self.0 = rest;
        Some(word)
    }
}
