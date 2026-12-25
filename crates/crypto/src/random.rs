//! Random values made for other crates: secrets a person is handed once, and
//! the salts of password hashes.

use aws_lc_rs::rand;
use tabellarius_types::id::{ID256_BYTES, ID256_TEXT_LEN, write_id256};
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Length of the salt of a password hash, in bytes: what RFC 9106 (section
/// 3.1) recommends for argon2.
pub const PASSWORD_SALT_LEN: usize = 16;

/// Length of the text of a [`RandomToken`], in bytes, all of them ASCII.
pub const RANDOM_TOKEN_LEN: usize = ID256_TEXT_LEN;

/// A secret of 256 random bits, as the text its holder is handed: lowercase
/// letters and digits, which a URL carries as they are. The server keeps
/// only a keyed hash of that text ([`CredentialLabel`](crate::CredentialLabel)),
/// so what a peer gives back is hashed as it came, without being decoded.
///
/// It is wiped on drop. The type implements neither `Debug` nor `Clone`.
///
/// ```
/// let token = tabellarius_crypto::RandomToken::generate().expect("random bytes");
/// assert_eq!(token.expose().len(), tabellarius_crypto::RANDOM_TOKEN_LEN);
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(token: &tabellarius_crypto::RandomToken) -> String {
///     format!("{token:?}")
/// }
/// ```
///
/// ```compile_fail
/// fn show(token: &tabellarius_crypto::RandomToken) -> String {
///     format!("{token}")
/// }
/// ```
pub struct RandomToken {
    text: Zeroizing<String>,
}

impl RandomToken {
    /// Draws one.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; ID256_BYTES]);
        rand::fill(bytes.as_mut())?;
        // Never grown, so no copy is left behind unzeroized.
        let mut text = Zeroizing::new(String::with_capacity(RANDOM_TOKEN_LEN));
        // Writing to a string does not fail.
        let _ = write_id256(&bytes, &mut *text);
        Ok(Self { text })
    }

    /// Its text: for its holder, and to be hashed.
    pub fn expose(&self) -> &str {
        &self.text
    }
}

/// Draws a number, evenly from those of 63 bits: a database holds them all.
pub fn random_number() -> Result<i64, CryptoError> {
    let mut bytes = [0u8; size_of::<u64>()];
    rand::fill(&mut bytes)?;
    Ok((u64::from_be_bytes(bytes) >> 1).cast_signed())
}

/// Draws the salt of a password hash.
pub fn password_salt() -> Result<[u8; PASSWORD_SALT_LEN], CryptoError> {
    let mut salt = [0u8; PASSWORD_SALT_LEN];
    rand::fill(&mut salt)?;
    Ok(salt)
}

#[cfg(test)]
mod tests {
    use tabellarius_types::id::parse_id256;

    use super::*;

    #[test]
    fn a_token_is_the_text_of_256_bits_and_no_two_are_equal() {
        let [first, second] = [(); 2].map(|()| RandomToken::generate().expect("drawn"));
        for token in [&first, &second] {
            let bytes = parse_id256(token.expose()).expect("the text of 256 bits");
            assert_ne!(bytes, [0; ID256_BYTES], "nothing was drawn");
            assert!(
                token
                    .expose()
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()),
                "a URL would have to escape it"
            );
            assert_eq!(token.text.capacity(), RANDOM_TOKEN_LEN, "it grew");
        }
        assert_ne!(first.expose(), second.expose());
    }

    #[test]
    fn a_number_is_drawn_from_the_whole_range() {
        let numbers: Vec<i64> = (0..256).map(|_| random_number().expect("drawn")).collect();
        assert!(numbers.iter().all(|number| *number >= 0));
        for half in [i64::MAX / 4..i64::MAX / 2, i64::MAX / 2..i64::MAX] {
            assert!(numbers.iter().any(|number| half.contains(number)));
        }
    }

    #[test]
    fn no_two_salts_are_equal() {
        let [first, second] = [(); 2].map(|()| password_salt().expect("drawn"));
        assert_ne!(first, second);
        assert_ne!(first, [0; PASSWORD_SALT_LEN]);
    }
}
