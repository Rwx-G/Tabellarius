//! A password as it was typed, the form it is hashed in, and the rules for
//! choosing one (FR-17).

use std::fmt;

use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
use tabellarius_crypto::{AppPasswordSecret, BreachedPasswordHash};
use tabellarius_types::address::Address;
use tabellarius_types::limits::{
    PASSWORD_LOCAL_PART_MIN_CODE_POINTS, PASSWORD_MAX_CODE_POINTS, PASSWORD_MIN_CODE_POINTS,
    PASSWORD_TEXT_MAX_BYTES,
};
use zeroize::Zeroizing;

use crate::BreachedPasswords;

/// The name of this server, which no password contains.
const PRODUCT_NAME: &str = "Tabellarius";

/// A password as somebody typed it, wiped on drop.
///
/// ```
/// let password = tabellarius_auth::Password::new("a long passphrase".to_owned());
/// assert_eq!(format!("{password:?}"), "Password(..)");
/// ```
pub struct Password(Zeroizing<String>);

impl Password {
    /// Takes over `typed`, whose memory is the only copy it knows of.
    pub fn new(typed: String) -> Self {
        Self(Zeroizing::new(typed))
    }

    /// The form this password is hashed in, or every rule it breaks for
    /// whoever chooses it for an account that has `words`.
    pub(crate) fn chosen(
        &self,
        words: &AccountWords,
        breached: BreachedPasswords<'_>,
    ) -> Result<Chosen, BrokenRules> {
        // Nothing else is looked at in a text this long.
        let Some((normalized, code_points)) = self.normalize() else {
            return Err(BrokenRules(vec![PasswordRule::TooLong]));
        };
        let text = &*normalized.0;
        let is_breached = || breached.contains(&BreachedPasswordHash::of(text));
        let broken: Vec<_> = PasswordRule::ALL
            .into_iter()
            .filter(|rule| match rule {
                PasswordRule::TooShort => code_points < PASSWORD_MIN_CODE_POINTS,
                PasswordRule::TooLong => code_points > PASSWORD_MAX_CODE_POINTS,
                PasswordRule::AccountWord => words.any_in(text),
                PasswordRule::Breached => is_breached(),
            })
            .collect();
        if broken.is_empty() {
            Ok(Chosen(normalized))
        } else {
            Err(BrokenRules(broken))
        }
    }

    /// The form this password is hashed in, for whoever signs in. None when
    /// it is longer than any that is stored.
    pub(crate) fn presented(&self) -> Option<Normalized> {
        self.normalize()
            .filter(|(_, code_points)| *code_points <= PASSWORD_MAX_CODE_POINTS)
            .map(|(normalized, _)| normalized)
    }

    /// The secret of an App password, when it has the shape of one.
    pub(crate) fn app_password(&self) -> Option<AppPasswordSecret> {
        AppPasswordSecret::parse_typed(&self.0)
    }

    /// The normalized form with its code points. None for a text too long to
    /// be read.
    fn normalize(&self) -> Option<(Normalized, usize)> {
        if self.0.len() > PASSWORD_TEXT_MAX_BYTES {
            return None;
        }
        let normalizer = ComposingNormalizerBorrowed::new_nfkc();
        let (text, code_points) = wiped(|| normalizer.normalize_iter(self.0.chars()));
        Some((Normalized(text), code_points))
    }
}

/// The text of `characters`, which gives the same ones each time, and how
/// many they are. Its memory never grows, so no copy is left behind that is
/// not wiped.
fn wiped<I: Iterator<Item = char>>(characters: impl Fn() -> I) -> (Zeroizing<String>, usize) {
    let (bytes, code_points) = characters().fold((0, 0), |(bytes, count), character| {
        (bytes + character.len_utf8(), count + 1)
    });
    let mut text = Zeroizing::new(String::with_capacity(bytes));
    text.extend(characters());
    (text, code_points)
}

/// Shows nothing of it, not even its length.
impl fmt::Debug for Password {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Password(..)")
    }
}

/// A password in NFKC, so that one typed on another keyboard gives the same
/// hash. Wiped on drop.
pub(crate) struct Normalized(Zeroizing<String>);

impl Normalized {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// A password that breaks no rule: only [`Password::chosen`] makes one, and
/// nothing else is hashed to be set.
pub(crate) struct Chosen(Normalized);

impl Chosen {
    /// The form to hash.
    pub(crate) fn into_normalized(self) -> Normalized {
        self.0
    }
}

/// The words no password of an account contains: the domain of its address,
/// in both forms, its local part unless it is short, and the name of this
/// server. Whatever contains the address contains its domain.
pub(crate) struct AccountWords(Vec<String>);

impl AccountWords {
    /// Those of the account at `address`, or those of every account.
    pub(crate) fn of(address: Option<&Address>) -> Self {
        let mut words = vec![PRODUCT_NAME.to_owned()];
        if let Some(address) = address {
            let local_part = address.local_part();
            if local_part.chars().count() >= PASSWORD_LOCAL_PART_MIN_CODE_POINTS {
                words.push(local_part.to_owned());
            }
            words.push(address.domain().as_str().to_owned());
            words.extend(address.domain().to_unicode());
        }
        Self::from_words(words)
    }

    fn from_words(words: Vec<String>) -> Self {
        let normalizer = ComposingNormalizerBorrowed::new_nfkc();
        let folded = |word: String| {
            let word: String = normalizer.normalize_iter(word.chars()).collect();
            without_case(word.chars()).collect()
        };
        Self(words.into_iter().map(folded).collect())
    }

    /// Whether one of them is in `text`, which is in NFKC.
    fn any_in(&self, text: &str) -> bool {
        let (text, _) = wiped(|| without_case(text.chars()));
        self.0.iter().any(|word| text.contains(word.as_str()))
    }
}

/// `characters`, which are in NFKC, without what tells their cases apart.
///
/// Lowercase alone does not do: a sigma has two of them, and the capital of
/// one letter is another letter or several. So each goes to lowercase, to
/// uppercase and back. That is done on decomposed letters, since some have
/// a capital in one form only, and what comes out is composed again: the
/// end of a word is then the end of a letter. The dot of an `i` goes, for a
/// Turkish keyboard has capitals with and without it.
fn without_case(characters: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    let folded = DecomposingNormalizerBorrowed::new_nfd()
        .normalize_iter(characters)
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .scan(None, |previous, character| {
            let dot = character == '\u{307}' && *previous == Some('i');
            *previous = Some(character);
            Some((!dot).then_some(character))
        })
        .flatten();
    ComposingNormalizerBorrowed::new_nfc().normalize_iter(folded)
}

/// A rule for choosing a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordRule {
    /// It has too few characters.
    TooShort,
    /// It has too many.
    TooLong,
    /// It contains a word tied to the account.
    AccountWord,
    /// It is in the list of breached passwords.
    Breached,
}

impl PasswordRule {
    /// Every rule, in the order they are told.
    pub const ALL: [Self; 4] = [
        Self::TooShort,
        Self::TooLong,
        Self::AccountWord,
        Self::Breached,
    ];

    /// Its name for a program, never given to another.
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::AccountWord => "account_word",
            Self::Breached => "breached",
        }
    }
}

impl fmt::Display for PasswordRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(
                formatter,
                "a password has at least {PASSWORD_MIN_CODE_POINTS} characters"
            ),
            Self::TooLong => write!(
                formatter,
                "a password has at most {PASSWORD_MAX_CODE_POINTS} characters"
            ),
            Self::AccountWord => write!(
                formatter,
                "a password contains neither the name nor the domain of the address, \
                 nor `{PRODUCT_NAME}`"
            ),
            Self::Breached => {
                formatter.write_str("this password is in a list of breached passwords")
            }
        }
    }
}

/// Every rule a password breaks, one at least.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct BrokenRules(Vec<PasswordRule>);

impl BrokenRules {
    /// The rules, in the order of [`PasswordRule::ALL`].
    pub fn rules(&self) -> &[PasswordRule] {
        &self.0
    }
}

impl fmt::Display for BrokenRules {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, rule) in self.0.iter().enumerate() {
            let separator = if index == 0 { "" } else { "; " };
            write!(formatter, "{separator}{rule}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::breached;

    fn password(text: &str) -> Password {
        Password::new(text.to_owned())
    }

    fn rules(text: &str, address: Option<&str>) -> Vec<PasswordRule> {
        let address = address.map(|address| Address::parse_typed(address).expect("an address"));
        match password(text).chosen(&AccountWords::of(address.as_ref()), breached()) {
            Ok(_) => Vec::new(),
            Err(broken) => broken.0,
        }
    }

    #[test]
    fn both_forms_of_an_accent_are_one_password_of_one_length() {
        for (composed, decomposed) in [
            ("\u{e9}", "e\u{301}"),
            // Compatibility: the ligature and the full width letter.
            ("fi", "\u{fb01}"),
            ("a", "\u{ff41}"),
            // Four code points of a decomposed one.
            ("\u{1fa7}", "\u{3c9}\u{314}\u{342}\u{345}"),
        ] {
            let [first, second] = [composed, decomposed]
                .map(|text| password(text).presented().expect("short enough"));
            assert_eq!(first.as_bytes(), second.as_bytes());
        }
        for (count, expected) in [
            (PASSWORD_MIN_CODE_POINTS - 1, &[PasswordRule::TooShort][..]),
            (PASSWORD_MIN_CODE_POINTS, &[]),
            (PASSWORD_MAX_CODE_POINTS, &[]),
            (PASSWORD_MAX_CODE_POINTS + 1, &[PasswordRule::TooLong]),
        ] {
            for form in [
                "\u{e9}",
                "e\u{301}",
                "\u{3c9}\u{314}\u{342}\u{345}",
                "\u{1f511}",
            ] {
                let text = form.repeat(count);
                assert_eq!(rules(&text, None), expected, "{count} of {form}");
                assert_eq!(
                    password(&text).presented().is_some(),
                    count <= PASSWORD_MAX_CODE_POINTS
                );
            }
        }
    }

    #[test]
    fn a_long_text_is_refused_before_it_is_read() {
        let marks = format!("a{}", "\u{301}".repeat(PASSWORD_TEXT_MAX_BYTES));
        assert_eq!(rules(&marks, None), [PasswordRule::TooLong]);
        assert!(password(&marks).presented().is_none());
    }

    #[test]
    fn the_rules_are_for_who_chooses() {
        assert_eq!(rules("short", None), [PasswordRule::TooShort]);
        assert!(password("short").presented().is_some());
        assert!(password("").presented().is_some());
    }

    #[test]
    fn the_normalized_form_never_grows() {
        // The second has one character for many.
        for text in ["\u{1f511}".repeat(20), "\u{fdfa}".repeat(7)] {
            let normalized = password(&text).presented().expect("short enough").0;
            assert_eq!(normalized.capacity(), normalized.len());
        }
    }

    #[test]
    fn a_word_of_the_account_is_found_in_any_case_and_form() {
        let latin = Some("user01@b\u{fc}cher.example");
        let greek = Some("user01@\u{3bf}\u{3b4}\u{3cc}\u{3c2}.example");
        for (address, text) in [
            (None, "my tabellarius passphrase"),
            (None, "MY TABELLARIUS PASSPHRASE"),
            (
                None,
                "my \u{ff34}\u{ff21}\u{ff22}\u{ff25}\u{ff2c}\u{ff2c}arius words",
            ),
            (latin, "the words of User01 here"),
            (latin, "user01@xn--bcher-kva.example"),
            (latin, "at XN--BCHER-KVA.example"),
            (latin, "at B\u{dc}CHER.example, always"),
            (latin, "at bu\u{308}cher.example, always"),
            // A sigma has another form inside a word.
            (greek, "at \u{39f}\u{394}\u{38c}\u{3a3}.EXAMPLE, always"),
            (greek, "at \u{3bf}\u{3b4}\u{3cc}\u{3c3}.example, always"),
        ] {
            assert_eq!(rules(text, address), [PasswordRule::AccountWord], "{text}");
        }
        for text in [
            "user 01 at the bucher example",
            "tabellariu s and its letters",
            "xn--bcher-kva dot example",
        ] {
            assert_eq!(rules(text, latin), [], "{text}");
        }
    }

    /// Each letter of Unicode, in a word typed in each case.
    #[test]
    fn a_word_is_found_in_each_case_whatever_its_letters() {
        let found = |word: &str, typed: &str| {
            let words = AccountWords::from_words(vec![word.to_owned()]);
            let text = password(&format!("at {typed}, always"));
            words.any_in(&text.presented().expect("short enough").0)
        };
        for letter in (char::MIN..=char::MAX).filter(|letter| letter.is_alphabetic()) {
            let word = format!("ma{letter}os");
            let title = format!("Ma{letter}os");
            for typed in [word.to_uppercase(), word.to_lowercase(), title] {
                assert!(found(&word, &typed), "U+{:04X}: {typed}", letter as u32);
            }
        }
        for (word, typed) in [
            // An iota with two marks, one letter in lowercase only.
            (
                "\u{3bc}\u{3b1}\u{390}\u{3bf}\u{3c2}",
                "\u{39c}\u{391}\u{3aa}\u{301}\u{39f}\u{3a3}",
            ),
            ("istanbul", "\u{130}STANBUL"),
            ("istanbul", "I\u{307}stanbul"),
            ("istanbul", "\u{131}stanbul"),
            ("i\u{307}stanbul", "ISTANBUL"),
            ("\u{131}rmak", "IRMAK"),
        ] {
            assert!(found(word, typed), "{word}: {typed}");
        }
        // Another letter than the last one of the word.
        assert!(!found("jose", "Jos\u{e9}phine"));
        assert!(!found("\u{ac00}", "\u{ac01}"));
    }

    #[test]
    fn a_short_local_part_is_no_word() {
        let shortest = "abcdefgh".get(..PASSWORD_LOCAL_PART_MIN_CODE_POINTS);
        let shortest = shortest.expect("ASCII");
        for (local_part, expected) in [
            (shortest, &[PasswordRule::AccountWord][..]),
            (&shortest[1..], &[]),
        ] {
            let address = format!("{local_part}@example.org");
            let text = format!("a passphrase with {local_part} in it");
            assert_eq!(rules(&text, Some(&address)), expected, "{local_part}");
            // Its address stays one, for the domain in it.
            let text = format!("a passphrase with {address} in it");
            assert_eq!(rules(&text, Some(&address)), [PasswordRule::AccountWord]);
        }
    }

    #[test]
    fn every_broken_rule_is_told_at_once() {
        let long = "user01 ".repeat(PASSWORD_MAX_CODE_POINTS / 6);
        for (text, expected) in [
            (
                "user01",
                [PasswordRule::TooShort, PasswordRule::AccountWord],
            ),
            (&long, [PasswordRule::TooLong, PasswordRule::AccountWord]),
        ] {
            assert_eq!(rules(text, Some("user01@example.org")), expected);
            let told = BrokenRules(expected.to_vec()).to_string();
            assert!(!told.contains("user01"), "{told}");
            for rule in expected {
                assert!(told.contains(&rule.to_string()), "{told}");
            }
        }
    }
}
