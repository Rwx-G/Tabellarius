//! The secret of an App password: drawn, shown in groups, and read back from
//! what a person typed into a device.

use aws_lc_rs::rand;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// The characters of a secret: none is taken for another when it is read from
/// a screen and typed again, so there is no `0`, `1`, `i`, `l` nor `o`.
const ALPHABET: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";

/// The characters of a secret, without separators.
const SECRET_LEN: usize = 28;

/// The characters between two separators.
const GROUP_LEN: usize = 4;

const SEPARATOR: char = '-';

// Half the characters hold half of the 128 bits a secret has at least, since
// the number of all secrets does not fit in an integer.
const _: () = assert!(
    SECRET_LEN.is_multiple_of(2) && (ALPHABET.len() as u128).pow(SECRET_LEN as u32 / 2) >= 1 << 64,
    "a secret has fewer than 128 random bits"
);

/// The secret of an App password, of at least 128 random bits, as its holder
/// types it into a device. The server keeps only a keyed hash of the text of
/// [`AppPasswordSecret::expose`]
/// ([`CredentialLabel::AppPassword`](crate::CredentialLabel::AppPassword)).
///
/// It is wiped on drop. The type implements neither `Debug` nor `Clone`.
///
/// ```
/// use tabellarius_crypto::AppPasswordSecret;
///
/// let secret = AppPasswordSecret::generate().expect("random bytes");
/// let typed = secret.grouped().to_uppercase().replace('-', " ");
/// let read = AppPasswordSecret::parse_typed(&typed).expect("the same secret");
/// assert_eq!(read.expose(), secret.expose());
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(secret: &tabellarius_crypto::AppPasswordSecret) -> String {
///     format!("{secret:?}")
/// }
/// ```
///
/// ```compile_fail
/// fn show(secret: &tabellarius_crypto::AppPasswordSecret) -> String {
///     format!("{secret}")
/// }
/// ```
pub struct AppPasswordSecret {
    text: Zeroizing<String>,
}

impl AppPasswordSecret {
    /// Draws one.
    pub fn generate() -> Result<Self, CryptoError> {
        // The bytes from here on would make some characters likelier.
        let fair = (256 / ALPHABET.len()) * ALPHABET.len();
        let mut bytes = Zeroizing::new([0u8; SECRET_LEN]);
        let mut text = empty();
        while text.len() < SECRET_LEN {
            rand::fill(bytes.as_mut())?;
            let drawn = bytes.iter().map(|&byte| usize::from(byte));
            for value in drawn.filter(|&value| value < fair) {
                if text.len() < SECRET_LEN {
                    text.push(char::from(ALPHABET[value % ALPHABET.len()]));
                }
            }
        }
        Ok(Self { text })
    }

    /// The secret `typed` is, in either case, with or without the separators
    /// and white space; none when it has not the shape of one.
    pub fn parse_typed(typed: &str) -> Option<Self> {
        let mut text = empty();
        for character in typed.chars() {
            if character == SEPARATOR || character.is_whitespace() {
                continue;
            }
            let lower = u8::try_from(character).ok()?.to_ascii_lowercase();
            if text.len() == SECRET_LEN || !ALPHABET.contains(&lower) {
                return None;
            }
            text.push(char::from(lower));
        }
        (text.len() == SECRET_LEN).then_some(Self { text })
    }

    /// Its text without separators: to be hashed.
    pub fn expose(&self) -> &str {
        &self.text
    }

    /// Its text in groups, for its holder.
    pub fn grouped(&self) -> Zeroizing<String> {
        // Never grown, so no copy is left behind unzeroized.
        let mut grouped =
            Zeroizing::new(String::with_capacity(SECRET_LEN + SECRET_LEN / GROUP_LEN));
        for (index, character) in self.text.chars().enumerate() {
            if index > 0 && index.is_multiple_of(GROUP_LEN) {
                grouped.push(SEPARATOR);
            }
            grouped.push(character);
        }
        grouped
    }
}

/// A text with room for a secret, so that it never grows and leaves no copy
/// behind unzeroized.
fn empty() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(SECRET_LEN))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn drawn() -> AppPasswordSecret {
        AppPasswordSecret::generate().expect("drawn")
    }

    #[test]
    fn a_secret_is_drawn_from_the_whole_alphabet_and_no_two_are_equal() {
        let secrets: Vec<_> = (0..200).map(|_| drawn()).collect();
        let texts: BTreeSet<&str> = secrets.iter().map(AppPasswordSecret::expose).collect();
        assert_eq!(texts.len(), secrets.len());
        let used: BTreeSet<u8> = texts.iter().flat_map(|text| text.bytes()).collect();
        assert_eq!(used, ALPHABET.iter().copied().collect());
        for secret in &secrets {
            assert_eq!(secret.expose().len(), SECRET_LEN);
            assert_eq!(secret.text.capacity(), SECRET_LEN, "it grew");
        }
    }

    #[test]
    fn no_character_is_taken_for_another() {
        for alike in [&b"0o"[..], b"1il"] {
            let shown = alike.iter().filter(|byte| ALPHABET.contains(byte)).count();
            assert!(shown <= 1, "{}", String::from_utf8_lossy(alike));
        }
    }

    #[test]
    fn what_is_shown_is_read_back_however_it_is_typed() {
        let secret = drawn();
        let shown = secret.grouped();
        assert_eq!(
            shown.capacity(),
            SECRET_LEN + SECRET_LEN / GROUP_LEN,
            "it grew"
        );
        let groups: Vec<&str> = shown.split(SEPARATOR).collect();
        assert_eq!(groups.concat(), secret.expose());
        assert!(groups.iter().all(|group| group.len() == GROUP_LEN));
        for typed in [
            shown.to_string(),
            groups.concat(),
            groups.join(" "),
            format!(" {}\n", groups.join("\u{a0}")),
            shown.to_uppercase(),
        ] {
            let read = AppPasswordSecret::parse_typed(&typed).expect("the same secret");
            assert_eq!(read.expose(), secret.expose(), "{typed:?}");
            assert_eq!(read.text.capacity(), SECRET_LEN, "it grew");
        }
    }

    #[test]
    fn what_has_another_shape_is_no_secret() {
        let secret = drawn();
        let text = secret.expose();
        for typed in [
            String::new(),
            "-".repeat(SECRET_LEN),
            text[1..].to_owned(),
            format!("{text}2"),
            format!("{}0", &text[1..]),
            format!("{}\u{e9}", &text[1..]),
            format!("{}\u{ff41}", &text[1..]),
            format!("{}_{}", &text[..4], &text[4..]),
        ] {
            assert!(AppPasswordSecret::parse_typed(&typed).is_none(), "{typed}");
        }
    }
}
