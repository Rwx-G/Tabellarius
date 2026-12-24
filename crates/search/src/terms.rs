//! Texts that are searched, as FTS5 takes them.

use tabellarius_query::{AddressField, Key, Query, SearchedText, TextField};
use tabellarius_types::limits::{SEARCH_TEXT_MAX_BYTES, SEARCH_TEXT_WORDS_MAX};

use crate::classes::Class;
use crate::search::SearchError;
use crate::text::without_marks;

/// The letters the last word of a text has at least to be found as the start
/// of a longer one, and those a text has to be found within words. What is
/// shorter starts so many words that finding them costs too much.
const SHORT: usize = 3;

/// One search in one of the two tables of the index.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Term {
    /// In `search_words`.
    Words(String),
    /// In `search_parts`.
    Parts(String),
}

impl Term {
    /// The search of `text` in `field`, or `None` for a header the index does
    /// not have.
    pub(crate) fn of(field: &TextField, text: &SearchedText) -> Option<Self> {
        let text = text.as_str();
        let columns = match field {
            TextField::Address(AddressField::From) => "sender",
            TextField::Address(AddressField::To) => "recipients",
            TextField::Address(AddressField::Cc) => "cc",
            TextField::Address(AddressField::Bcc) => "bcc",
            TextField::Subject => "subject",
            TextField::AttachmentName => "attachments",
            TextField::Body => {
                return Some(Self::Words(format!(
                    "{{body attachments}} : {}",
                    words(text)
                )));
            }
            TextField::Anywhere => return Some(Self::Words(words(text))),
            TextField::Header(_) => return None,
        };
        let part = without_marks(text);
        Some(if part.chars().count() < SHORT {
            Self::Words(format!("{columns} : {}", words(text)))
        } else {
            Self::Parts(format!("{columns} : {}", quoted(&part)))
        })
    }
}

/// Checks each text of `query`, and gives the words of the one that has most.
///
/// # Errors
///
/// [`SearchError::NoWord`] and [`SearchError::TextTooLong`]. Such a text is
/// refused, and neither shortened nor said to be nowhere: once denied, that
/// would name messages that have it.
pub(crate) fn check(query: &Query) -> Result<usize, SearchError> {
    match query.key() {
        Key::Text(field, text) => words_of(field, text.as_str()),
        Key::And(queries) | Key::Or(queries) => queries
            .iter()
            .try_fold(0, |most, query| Ok(most.max(check(query)?))),
        Key::Not(query) => check(query),
        _ => Ok(0),
    }
}

/// The words FTS5 looks for to find `text` in `field`: a run of three
/// characters is one in the parts.
fn words_of(field: &TextField, text: &str) -> Result<usize, SearchError> {
    if text.len() > SEARCH_TEXT_MAX_BYTES {
        return Err(SearchError::TextTooLong);
    }
    let characters = without_marks(text).chars().count();
    let count = match field {
        // Its bytes are compared with those of the header.
        TextField::Header(_) => 0,
        TextField::Address(_) | TextField::Subject | TextField::AttachmentName
            if characters >= SHORT =>
        {
            characters + 1 - SHORT
        }
        _ => {
            let words = Words::of(text);
            if !words.has_a_letter {
                return Err(SearchError::NoWord);
            }
            words.count
        }
    };
    if count > SEARCH_TEXT_WORDS_MAX {
        return Err(SearchError::TextTooLong);
    }
    Ok(count)
}

/// What there is to know of the words of a text.
#[derive(Debug, Default, PartialEq, Eq)]
struct Words {
    /// How many there are at most.
    count: usize,
    has_a_letter: bool,
    /// The letters the last one has at least.
    last: usize,
}

impl Words {
    fn of(text: &str) -> Self {
        let mut words = Self::default();
        let mut is_in_word = false;
        for character in text.chars() {
            match Class::of(character) {
                Class::Letter => {
                    if !is_in_word {
                        words.count += 1;
                        words.last = 0;
                    }
                    words.last += 1;
                    words.has_a_letter = true;
                    is_in_word = true;
                }
                Class::Mark => {}
                Class::Between => is_in_word = false,
                Class::Unsure => {
                    // Maybe a word of its own, or the end of the last one.
                    words.count += 1;
                    words.last = 0;
                    is_in_word = false;
                }
            }
        }
        words
    }
}

/// The words of `text` in a row, the last one the start of a word when it is
/// long enough.
fn words(text: &str) -> String {
    let quoted = quoted(text);
    if Words::of(text).last < SHORT {
        quoted
    } else {
        format!("{quoted} *")
    }
}

/// `text` as one string of FTS5, in which nothing has a meaning but the
/// quotes, which are doubled. FTS5 reads up to a zero, and no word has any
/// control character.
fn quoted(text: &str) -> String {
    let text = text.replace('"', "\"\"").replace(char::is_control, " ");
    format!("\"{text}\"")
}

#[cfg(test)]
mod tests {
    use tabellarius_query::{Key, Query};

    use super::*;

    fn term(query: &Query) -> Option<Term> {
        match query.key() {
            Key::Text(field, text) => Term::of(field, text),
            other => panic!("not a text: {other:?}"),
        }
    }

    #[test]
    fn a_text_is_one_string_whatever_is_in_it() {
        for (text, expected) in [
            ("lunch", "\"lunch\" *"),
            ("at noon", "\"at noon\" *"),
            ("noon at", "\"noon at\""),
            ("lunch!", "\"lunch!\" *"),
            ("a\" OR *", "\"a\"\" OR *\""),
            ("nul\0l", "\"nul l\""),
        ] {
            let found = term(&Query::anywhere(text));
            assert_eq!(found, Some(Term::Words(expected.to_owned())), "{text:?}");
        }
    }

    #[test]
    fn a_header_is_searched_within_its_words_when_the_text_is_long_enough() {
        let subject = |text: &str| term(&Query::subject(text));
        let words = |text: &str| Some(Term::Words(text.to_owned()));
        let parts = |text: &str| Some(Term::Parts(text.to_owned()));
        assert_eq!(subject("ab"), words("subject : \"ab\""));
        assert_eq!(subject("a\u{301}b"), words("subject : \"a\u{301}b\""));
        assert_eq!(subject("abc"), parts("subject : \"abc\""));
        assert_eq!(subject("a\u{301}bc"), parts("subject : \"abc\""));
        let from = Query::address(AddressField::From, "martin@");
        assert_eq!(term(&from), parts("sender : \"martin@\""));
        let body = term(&Query::body("union"));
        assert_eq!(body, words("{body attachments} : \"union\" *"));
    }
}
