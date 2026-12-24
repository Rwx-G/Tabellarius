//! Texts that are searched.

use std::borrow::Cow;
use std::fmt;

use tabellarius_types::text::searched;

/// `text` with the letters that stand for two written as two: `œ`, `æ` and
/// `ß`, in both cases and with an accent or not, and without the characters
/// that show nothing, as [`searched`] has it.
///
/// The rows of the index and the texts searched in it both go through this,
/// so that `coeur` finds `cœur` and the other way round. The index folds case
/// and accents by itself, but takes a soft hyphen for the end of a word. A
/// folded text is never longer, and folding it again changes nothing.
///
/// ```
/// use tabellarius_query::fold;
///
/// assert_eq!(fold("Cœur, Straße"), "Coeur, Strasse");
/// assert_eq!(fold("réunion"), "réunion");
/// assert_eq!(fold("in\u{ad}voice"), "invoice");
/// ```
pub fn fold(text: &str) -> Cow<'_, str> {
    let is_kept =
        |character| two_letters(character).is_none() && searched(character) == Some(character);
    if text.chars().all(is_kept) {
        return Cow::Borrowed(text);
    }
    let mut folded = String::with_capacity(text.len());
    for character in text.chars().filter_map(searched) {
        match two_letters(character) {
            Some(letters) => folded.push_str(letters),
            None => folded.push(character),
        }
    }
    Cow::Owned(folded)
}

const fn two_letters(character: char) -> Option<&'static str> {
    Some(match character {
        'œ' => "oe",
        'Œ' => "OE",
        'æ' | 'ǽ' | 'ǣ' => "ae",
        'Æ' | 'Ǽ' | 'Ǣ' => "AE",
        'ß' => "ss",
        'ẞ' => "SS",
        _ => return None,
    })
}

/// A text to search, already through [`fold`]. In
/// [`TextField::Header`](crate::TextField::Header) an empty one asks whether
/// the header is there. In another field it is one of which nothing is seen.
///
/// What cannot be found by an index of words, as that one or one of signs
/// alone, is for whoever has the index to refuse: taken for a text that is
/// nowhere, it would have a search that denies it name every message.
///
/// Its `Debug` form gives its length alone.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SearchedText(String);

impl SearchedText {
    pub(crate) fn new(text: &str) -> Self {
        Self(fold(text).into_owned())
    }

    /// The text, as somebody typed it but for [`fold`]: any character may be
    /// in it, those the syntax of the index gives a meaning to included.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SearchedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SearchedText({} bytes)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_letter_that_stands_for_two_is_folded_in_both_cases() {
        let mut folded = 0;
        for character in '\0'..=char::MAX {
            let text = character.to_string();
            let Some(letters) = two_letters(character) else {
                let expected: String = searched(character).into_iter().collect();
                let found = fold(&text);
                assert_eq!(matches!(found, Cow::Borrowed(_)), expected == text);
                assert_eq!(found, expected, "{character:?}");
                continue;
            };
            folded += 1;
            assert_eq!(fold(&text), letters);
            assert!(letters.len() <= text.len(), "{character}");
            assert_eq!(fold(letters), letters);
            // The other case is the same letters in the other case. The upper
            // case of `ß` is two letters already.
            for other in [text.to_lowercase(), text.to_uppercase()] {
                assert!(fold(&other).eq_ignore_ascii_case(letters), "{character}");
            }
        }
        assert!(folded > 0);
        assert_eq!(fold("a\u{e6}\u{301}b"), "aae\u{301}b");
    }
}
