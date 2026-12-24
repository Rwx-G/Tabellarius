//! The names of Mailboxes. `/` separates the levels of the hierarchy, and
//! every level but the last is a Mailbox too.

use std::fmt;

use icu_normalizer::ComposingNormalizerBorrowed;
use serde::{Deserialize, Serialize};
use tabellarius_types::limits::{MAILBOX_LEVELS_MAX, MAILBOX_NAME_MAX_BYTES};
use tabellarius_types::text::shows_nothing;

use crate::mailbox::MailboxRole;

const SEPARATOR: char = '/';

/// The name of a Mailbox with those of the Mailboxes above it, in the
/// normalization form C of Unicode: two that look the same but for their case
/// are one. Its debug form is only its length: a User chose it.
///
/// ```
/// use tabellarius_store::MailboxName;
///
/// assert_eq!(MailboxName::parse("INBOX/Lists")?.as_str(), "Inbox/Lists");
/// assert!(MailboxName::parse("Lists//Rust").is_err());
/// # Ok::<(), tabellarius_store::MailboxNameError>(())
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MailboxName(String);

/// Why a text is not the name of a Mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MailboxNameError {
    /// Nothing stands at one of the levels.
    #[error("a level of the name is empty")]
    EmptyLevel,
    /// It holds a control character or a line separator.
    #[error("the name holds a control character")]
    ControlCharacter,
    /// A level starts or ends with white space.
    #[error("a level of the name starts or ends with white space")]
    OuterSpace,
    /// It holds a character that shows nothing, where no emoji and no script
    /// needs it.
    #[error("the name holds a character that shows nothing")]
    InvisibleCharacter,
    /// It is longer than [`MAILBOX_NAME_MAX_BYTES`].
    #[error("the name is longer than {MAILBOX_NAME_MAX_BYTES} bytes")]
    TooLong,
    /// It has more levels than [`MAILBOX_LEVELS_MAX`].
    #[error("the name has more than {MAILBOX_LEVELS_MAX} levels")]
    TooDeep,
}

impl MailboxName {
    /// The name `text`. Its first level is that of the Inbox whatever its
    /// case (RFC 9051, section 5.1). Any other case makes another name, as in
    /// the servers mail is imported from.
    pub fn parse(text: &str) -> Result<Self, MailboxNameError> {
        let normalized = Self::normal_form(text);
        let text = normalized.as_ref();
        if text.len() > MAILBOX_NAME_MAX_BYTES {
            return Err(MailboxNameError::TooLong);
        }
        if text.split(SEPARATOR).any(str::is_empty) {
            return Err(MailboxNameError::EmptyLevel);
        }
        if text.split(SEPARATOR).count() > MAILBOX_LEVELS_MAX {
            return Err(MailboxNameError::TooDeep);
        }
        let ends_line = |character| matches!(character, '\u{2028}' | '\u{2029}');
        if text
            .chars()
            .any(|character| character.is_control() || ends_line(character))
        {
            return Err(MailboxNameError::ControlCharacter);
        }
        if text.split(SEPARATOR).any(hides_a_character) {
            return Err(MailboxNameError::InvisibleCharacter);
        }
        if text.split(SEPARATOR).any(|level| level.trim() != level) {
            return Err(MailboxNameError::OuterSpace);
        }
        let inbox = MailboxRole::Inbox.mailbox_name();
        let first = text.split(SEPARATOR).next().unwrap_or_default();
        Ok(Self(if first.eq_ignore_ascii_case(inbox) {
            format!("{inbox}{}", &text[first.len()..])
        } else {
            text.to_owned()
        }))
    }

    /// `text` in the form names are kept in: what is compared with them, such
    /// as the pattern of a list, is in it too.
    pub fn normal_form(text: &str) -> std::borrow::Cow<'_, str> {
        ComposingNormalizerBorrowed::new_nfc().normalize(text)
    }

    /// One read from a row, which holds what was parsed.
    pub(crate) fn from_stored(name: String) -> Self {
        Self(name)
    }

    /// As it is stored.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The Mailboxes above it, the highest first.
    pub(crate) fn parents(&self) -> impl Iterator<Item = MailboxName> + '_ {
        self.0
            .match_indices(SEPARATOR)
            .map(|(end, _)| Self(self.0[..end].to_owned()))
    }

    /// The name of a Mailbox below `from` once `from` is called `to`.
    pub(crate) fn moved(
        &self,
        from: &MailboxName,
        to: &MailboxName,
    ) -> Result<MailboxName, MailboxNameError> {
        Self::parse(&format!("{}{}", to.0, &self.0[from.0.len()..]))
    }
}

impl fmt::Debug for MailboxName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} bytes", self.0.len())
    }
}

/// Whether `level` holds a character that shows nothing and that nothing
/// needs. An emoji is made with U+FE0F after a character, and with U+200D
/// between two; Persian and other scripts write U+200C and U+200D within a
/// word. Anywhere else, these three hide like the others.
fn hides_a_character(level: &str) -> bool {
    const EMOJI_FORM: char = '\u{fe0f}';
    const JOINERS: [char; 2] = ['\u{200c}', '\u{200d}'];
    let shows = |character: char| !shows_nothing(character) && !character.is_whitespace();
    let mut before = None;
    let mut characters = level.chars().peekable();
    while let Some(character) = characters.next() {
        let is_needed = match character {
            EMOJI_FORM => before.is_some_and(shows),
            // The form of an emoji belongs to the character it follows.
            _ if JOINERS.contains(&character) => {
                before.is_some_and(|before| shows(before) || before == EMOJI_FORM)
                    && characters.peek().is_some_and(|&after| shows(after))
            }
            _ => !shows_nothing(character),
        };
        if !is_needed {
            return true;
        }
        before = Some(character);
    }
    false
}

/// Whether the Mailbox `name` is below `parent`, at any level.
pub(crate) fn is_below(name: &str, parent: &str) -> bool {
    name.strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with(SEPARATOR))
}

/// The bounds between which the names below `parent` are in the order of
/// bytes, both left out: a range an index finds, which `LIKE` is not.
pub(crate) fn bounds_below(parent: &str) -> [String; 2] {
    const AFTER_SEPARATOR: char = '0';
    const _: () = assert!(AFTER_SEPARATOR as u32 == SEPARATOR as u32 + 1);
    [SEPARATOR, AFTER_SEPARATOR].map(|end| format!("{parent}{end}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_has_no_empty_level_no_control_and_a_bounded_size() {
        for (text, error) in [
            ("", MailboxNameError::EmptyLevel),
            ("/a", MailboxNameError::EmptyLevel),
            ("a/", MailboxNameError::EmptyLevel),
            ("a//b", MailboxNameError::EmptyLevel),
            ("a\nb", MailboxNameError::ControlCharacter),
            ("a\u{85}", MailboxNameError::ControlCharacter),
            ("a\u{2028}b", MailboxNameError::ControlCharacter),
            (" a", MailboxNameError::OuterSpace),
            ("a /b", MailboxNameError::OuterSpace),
            ("a/\u{a0}b", MailboxNameError::OuterSpace),
            (" ", MailboxNameError::OuterSpace),
            ("a\u{200b}b", MailboxNameError::InvisibleCharacter),
            ("a/\u{feff}", MailboxNameError::InvisibleCharacter),
        ] {
            assert_eq!(MailboxName::parse(text), Err(error), "{text:?}");
        }
        let longest = "x".repeat(MAILBOX_NAME_MAX_BYTES);
        assert!(MailboxName::parse(&longest).is_ok());
        let longer = format!("{longest}x");
        assert_eq!(MailboxName::parse(&longer), Err(MailboxNameError::TooLong));
        let deepest = vec!["x"; MAILBOX_LEVELS_MAX].join("/");
        assert!(MailboxName::parse(&deepest).is_ok());
        let deeper = format!("{deepest}/x");
        assert_eq!(MailboxName::parse(&deeper), Err(MailboxNameError::TooDeep));
    }

    /// The bound holds of the name as it is kept.
    #[test]
    fn a_name_is_normalized_and_keeps_its_case() {
        let composed = MailboxName::parse("Caf\u{e9}/\u{c5}").expect("a name");
        assert_eq!(composed.as_str(), "Caf\u{e9}/\u{c5}");
        for text in ["Cafe\u{301}/A\u{30a}", "Caf\u{e9}/\u{212b}"] {
            assert_eq!(MailboxName::parse(text).as_ref(), Ok(&composed), "{text:?}");
        }
        for text in ["two words", "work", "Work"] {
            assert_eq!(MailboxName::parse(text).expect("a name").as_str(), text);
        }
        let accents = "e\u{301}".repeat(MAILBOX_NAME_MAX_BYTES / 2);
        assert!(MailboxName::parse(&accents).is_ok());
    }

    #[test]
    fn emoji_and_scripts_keep_the_invisible_characters_they_need() {
        for text in [
            "\u{2764}\u{fe0f}",
            "\u{2764}\u{fe0f} Family/\u{2764}\u{fe0f}",
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
            // A heart on fire, whose first character has a form.
            "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
        ] {
            assert_eq!(MailboxName::parse(text).expect("a name").as_str(), text);
        }
        for hidden in ['\u{fe0f}', '\u{200c}', '\u{200d}'] {
            for text in [
                format!("{hidden}"),
                format!("{hidden}a"),
                format!("a/{hidden}b"),
                format!("a{hidden}{hidden}b"),
                format!("a {hidden}b"),
            ] {
                let error = Err(MailboxNameError::InvisibleCharacter);
                assert_eq!(MailboxName::parse(&text), error, "{text:?}");
            }
            // Only the form of an emoji ends a level.
            for text in [format!("a{hidden}"), format!("a{hidden}/b")] {
                let is_taken = MailboxName::parse(&text).is_ok();
                assert_eq!(is_taken, hidden == '\u{fe0f}', "{text:?}");
            }
        }
    }

    #[test]
    fn the_inbox_has_one_name_whatever_its_case() {
        for (text, name) in [
            ("inbox", "Inbox"),
            ("INBOX/a", "Inbox/a"),
            ("Inboxes", "Inboxes"),
            ("a/INBOX", "a/INBOX"),
        ] {
            assert_eq!(MailboxName::parse(text).expect("a name").as_str(), name);
        }
    }

    #[test]
    fn what_is_below_a_name_lies_between_its_bounds() {
        let [after, before] = bounds_below("a");
        for name in [
            "a",
            "a/b",
            "a/b/c",
            "a/\u{10ffff}",
            "a-b",
            "a0",
            "ab",
            "A/b",
            "b/a",
        ] {
            let between = after.as_str() < name && name < before.as_str();
            assert_eq!(between, is_below(name, "a"), "{name}");
        }
    }

    #[test]
    fn the_parents_come_from_the_highest_down() {
        let name = MailboxName::parse("a/b/c").expect("a name");
        let parents: Vec<_> = name.parents().map(|parent| parent.0).collect();
        assert_eq!(parents, ["a", "a/b"]);
    }
}
