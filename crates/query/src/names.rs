//! Names a search gives: those of headers and of keywords.

use std::fmt;

/// Why a text is no [`HeaderName`] or no [`Keyword`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// There is nothing in it.
    #[error("the name is empty")]
    Empty,
    /// It holds a character that none may have.
    #[error("the name holds a character that is not allowed there")]
    Character,
}

fn name(text: &str, is_allowed: fn(u8) -> bool) -> Result<String, NameError> {
    if text.is_empty() {
        return Err(NameError::Empty);
    }
    if !text.bytes().all(is_allowed) {
        return Err(NameError::Character);
    }
    Ok(text.to_ascii_lowercase())
}

/// The name of a header field, in lower case, as RFC 5322 (section 2.2) lets
/// one be: visible ASCII without a colon.
///
/// Its `Debug` form gives its length alone: whoever searches typed it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HeaderName(String);

impl HeaderName {
    /// Reads a name, in any case.
    ///
    /// # Errors
    ///
    /// [`NameError`] when no header has such a name.
    ///
    /// ```
    /// use tabellarius_query::HeaderName;
    ///
    /// assert_eq!(HeaderName::new("List-ID")?.as_str(), "list-id");
    /// assert!(HeaderName::new("List-ID:").is_err());
    /// # Ok::<(), tabellarius_query::NameError>(())
    /// ```
    pub fn new(text: &str) -> Result<Self, NameError> {
        name(text, |byte| byte.is_ascii_graphic() && byte != b':').map(Self)
    }

    /// The name, in lower case.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HeaderName({} bytes)", self.0.len())
    }
}

/// A keyword of a message, in lower case as the store keeps it: an atom of
/// IMAP (RFC 9051, section 9), so without the backslash of a [`Flag`](crate::Flag).
///
/// Its `Debug` form gives its length alone.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Keyword(String);

impl Keyword {
    /// Reads a keyword, in any case.
    ///
    /// # Errors
    ///
    /// [`NameError`] when it is no atom.
    ///
    /// ```
    /// use tabellarius_query::Keyword;
    ///
    /// assert_eq!(Keyword::new("$Forwarded")?.as_str(), "$forwarded");
    /// assert!(Keyword::new("\\Seen").is_err());
    /// # Ok::<(), tabellarius_query::NameError>(())
    /// ```
    pub fn new(text: &str) -> Result<Self, NameError> {
        /// The `atom-specials` that are visible.
        const SPECIALS: &[u8] = b"(){%*\"\\]";
        name(text, |byte| {
            byte.is_ascii_graphic() && !SPECIALS.contains(&byte)
        })
        .map(Self)
    }

    /// The keyword, in lower case.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Keyword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keyword({} bytes)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_visible_ascii_without_what_ends_one() {
        assert_eq!(HeaderName::new(""), Err(NameError::Empty));
        assert_eq!(Keyword::new(""), Err(NameError::Empty));
        for text in ["a b", "a\n", "a\0", "\u{e9}", "a\u{7f}"] {
            assert_eq!(HeaderName::new(text), Err(NameError::Character));
            assert_eq!(Keyword::new(text), Err(NameError::Character));
        }
        assert!(HeaderName::new("X-(a)\\").is_ok());
        assert_eq!(HeaderName::new("X:"), Err(NameError::Character));
        for special in ["(", ")", "{", "%", "*", "\"", "\\", "]"] {
            assert_eq!(Keyword::new(special), Err(NameError::Character));
        }
        assert!(Keyword::new("a:b[}").is_ok());
    }
}
