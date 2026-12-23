//! A password as it was typed, the form it is hashed in, and the rules for
//! choosing one (FR-17).

use std::fmt;

use icu_normalizer::ComposingNormalizerBorrowed;
use tabellarius_crypto::AppPasswordSecret;
use tabellarius_types::limits::{
    PASSWORD_MAX_CODE_POINTS, PASSWORD_MIN_CODE_POINTS, PASSWORD_TEXT_MAX_BYTES,
};
use zeroize::Zeroizing;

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

    /// The form this password is hashed in, or the rule it breaks for whoever
    /// chooses it.
    pub(crate) fn chosen(&self) -> Result<Normalized, PasswordRule> {
        let (normalized, code_points) = self.normalize().ok_or(PasswordRule::TooLong)?;
        if code_points < PASSWORD_MIN_CODE_POINTS {
            return Err(PasswordRule::TooShort);
        }
        Ok(normalized)
    }

    /// The form this password is hashed in, for whoever signs in. None when
    /// it is longer than any that is stored.
    pub(crate) fn presented(&self) -> Option<Normalized> {
        self.normalize().map(|(normalized, _)| normalized)
    }

    /// The secret of an App password, when it has the shape of one.
    pub(crate) fn app_password(&self) -> Option<AppPasswordSecret> {
        AppPasswordSecret::parse_typed(&self.0)
    }

    /// The normalized form with its code points, none past the longest.
    fn normalize(&self) -> Option<(Normalized, usize)> {
        if self.0.len() > PASSWORD_TEXT_MAX_BYTES {
            return None;
        }
        // Never grown, so no copy is left behind unzeroized.
        let mut text = Zeroizing::new(String::with_capacity(
            PASSWORD_MAX_CODE_POINTS * char::MAX.len_utf8(),
        ));
        let mut code_points = 0;
        let normalizer = ComposingNormalizerBorrowed::new_nfkc();
        for character in normalizer.normalize_iter(self.0.chars()) {
            if code_points == PASSWORD_MAX_CODE_POINTS {
                return None;
            }
            text.push(character);
            code_points += 1;
        }
        Some((Normalized(text), code_points))
    }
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

/// Why nobody can choose a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordRule {
    /// It has too few characters.
    #[error("a password has at least {PASSWORD_MIN_CODE_POINTS} characters")]
    TooShort,
    /// It has too many.
    #[error("a password has at most {PASSWORD_MAX_CODE_POINTS} characters")]
    TooLong,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn password(text: &str) -> Password {
        Password::new(text.to_owned())
    }

    fn rule(text: &str) -> Option<PasswordRule> {
        password(text).chosen().err()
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
            (PASSWORD_MIN_CODE_POINTS - 1, Some(PasswordRule::TooShort)),
            (PASSWORD_MIN_CODE_POINTS, None),
            (PASSWORD_MAX_CODE_POINTS, None),
            (PASSWORD_MAX_CODE_POINTS + 1, Some(PasswordRule::TooLong)),
        ] {
            for form in [
                "\u{e9}",
                "e\u{301}",
                "\u{3c9}\u{314}\u{342}\u{345}",
                "\u{1f511}",
            ] {
                assert_eq!(rule(&form.repeat(count)), expected, "{count} of {form}");
            }
        }
    }

    #[test]
    fn a_long_text_is_refused_before_it_is_read() {
        let marks = format!("a{}", "\u{301}".repeat(PASSWORD_TEXT_MAX_BYTES));
        assert_eq!(rule(&marks), Some(PasswordRule::TooLong));
        assert!(password(&marks).presented().is_none());
    }

    #[test]
    fn the_rules_are_for_who_chooses() {
        assert_eq!(rule("short"), Some(PasswordRule::TooShort));
        assert!(password("short").presented().is_some());
        assert!(password("").presented().is_some());
    }

    #[test]
    fn the_normalized_form_never_grows() {
        let longest = password(&"\u{1f511}".repeat(PASSWORD_MAX_CODE_POINTS));
        let normalized = longest.chosen().expect("allowed").0;
        assert_eq!(
            normalized.capacity(),
            PASSWORD_MAX_CODE_POINTS * char::MAX.len_utf8()
        );
    }
}
