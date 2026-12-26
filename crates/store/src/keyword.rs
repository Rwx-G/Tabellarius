//! The keywords of a message (AD-7): its flags, but for `\Deleted`, which
//! belongs to a membership.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_types::limits::{
    KEYWORD_MAX_BYTES, MESSAGE_KEYWORDS_MAX, MESSAGE_KEYWORDS_MAX_BYTES,
};

/// What a keyword may not hold beside spaces and controls: neither JMAP
/// (RFC 8621, section 4.1.1) nor IMAP can write it.
const REFUSED: &str = "(){]%*\"\\";

/// A flag of a message as JMAP writes it, in lower case: `$seen` for the
/// `\Seen` of IMAP. Its debug form is only its length, since a User may have
/// chosen it.
///
/// ```
/// use tabellarius_store::Keyword;
///
/// assert_eq!(Keyword::parse("$Seen")?, Keyword::SEEN);
/// assert!(Keyword::parse("two words").is_err());
/// # Ok::<(), tabellarius_store::KeywordError>(())
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Keyword(std::borrow::Cow<'static, str>);

/// The text is not one a keyword can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a keyword has 1 to {KEYWORD_MAX_BYTES} printable ASCII characters, none of {REFUSED}")]
pub struct KeywordError;

impl Keyword {
    /// The message was read.
    pub const SEEN: Keyword = Keyword(std::borrow::Cow::Borrowed("$seen"));
    /// The message was answered.
    pub const ANSWERED: Keyword = Keyword(std::borrow::Cow::Borrowed("$answered"));
    /// The message was marked to be found again.
    pub const FLAGGED: Keyword = Keyword(std::borrow::Cow::Borrowed("$flagged"));
    /// Somebody took the message for spam.
    pub const JUNK: Keyword = Keyword(std::borrow::Cow::Borrowed("$junk"));
    /// Somebody said that it is none.
    pub const NOT_JUNK: Keyword = Keyword(std::borrow::Cow::Borrowed("$notjunk"));
    /// The message is being written.
    pub const DRAFT: Keyword = Keyword(std::borrow::Cow::Borrowed("$draft"));

    /// The keyword `text`, whatever its case.
    pub fn parse(text: &str) -> Result<Self, KeywordError> {
        let is_taken =
            |character: char| character.is_ascii_graphic() && !REFUSED.contains(character);
        if text.is_empty() || text.len() > KEYWORD_MAX_BYTES || !text.chars().all(is_taken) {
            return Err(KeywordError);
        }
        Ok(Self(text.to_ascii_lowercase().into()))
    }

    /// One read from a row, which holds what was parsed.
    pub(crate) fn from_stored(text: String) -> Self {
        Self(text.into())
    }

    /// As it is stored.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Keyword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} bytes", self.0.len())
    }
}

/// Whether one message may have `keywords`.
pub(crate) fn fit_one_message(keywords: &BTreeSet<Keyword>) -> bool {
    let bytes = keywords.iter().map(|keyword| keyword.0.len());
    keywords.len() <= MESSAGE_KEYWORDS_MAX && bytes.sum::<usize>() <= MESSAGE_KEYWORDS_MAX_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keyword_is_what_both_protocols_can_write() {
        for (text, stored) in [
            ("$Forwarded", "$forwarded"),
            ("Work", "work"),
            ("a[b", "a[b"),
        ] {
            assert_eq!(Keyword::parse(text).expect("taken").as_str(), stored);
        }
        assert!(Keyword::parse(&"x".repeat(KEYWORD_MAX_BYTES)).is_ok());
        let long = "x".repeat(KEYWORD_MAX_BYTES + 1);
        for text in ["", " ", "a b", "caf\u{e9}", "a\u{7f}", "\\seen", &long] {
            assert_eq!(Keyword::parse(text), Err(KeywordError), "{text}");
        }
        for refused in REFUSED.chars() {
            assert!(Keyword::parse(&format!("a{refused}")).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_known_keywords_are_in_the_stored_form() {
        for known in [Keyword::SEEN, Keyword::DRAFT] {
            assert_eq!(Keyword::parse(known.as_str()).as_ref(), Ok(&known));
        }
    }
}
