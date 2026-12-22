//! The first KEK generation of a new host, on its way into the credential.

use std::fmt::Write;

use aws_lc_rs::{constant_time, rand};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::kdf::KEY_LEN;
use crate::master_key::KekGeneration;

/// The generation a new host starts from.
const FIRST_GENERATION: KekGeneration = KekGeneration::new(1);

/// The longest credential line: a `u32`, a space, the key and a line end.
const LINE_LEN_MAX: usize = 10 + 1 + 2 * KEY_LEN + 1;

/// A new Master key: KEK generation 1, random, in the format
/// [`MasterKeys`](crate::MasterKeys) reads. It lives only until
/// `systemd-creds` encrypted it, and is zeroized on drop. The type
/// implements neither `Debug` nor `Clone`.
///
/// ```
/// let key = tabellarius_crypto::NewMasterKey::generate().expect("random bytes");
/// assert!(key.is_held_by(key.expose_credential()));
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(key: &tabellarius_crypto::NewMasterKey) -> String {
///     format!("{key:?}")
/// }
/// ```
pub struct NewMasterKey {
    credential: Zeroizing<String>,
}

impl NewMasterKey {
    /// Generates one.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        rand::fill(key.as_mut())?;
        // Never grown, so no copy is left behind unzeroized.
        let mut credential = Zeroizing::new(String::with_capacity(LINE_LEN_MAX));
        // Writing to a string does not fail.
        let _ = write!(credential, "{FIRST_GENERATION} ");
        for byte in key.iter() {
            let _ = write!(credential, "{byte:02x}");
        }
        credential.push('\n');
        Ok(Self { credential })
    }

    /// The content of the credential, key bytes included: for the standard
    /// input of `systemd-creds` alone.
    pub fn expose_credential(&self) -> &[u8] {
        self.credential.as_bytes()
    }

    /// Whether `credential` is this key, compared in constant time.
    pub fn is_held_by(&self, credential: &[u8]) -> bool {
        constant_time::verify_slices_are_equal(self.expose_credential(), credential).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::master_key::{CredentialName, MasterKeys};

    #[test]
    fn a_new_master_key_is_what_the_loader_reads() {
        let key = NewMasterKey::generate().expect("generated");
        let loaded = MasterKeys::parse(key.expose_credential(), &CredentialName::default())
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            loaded.generations().collect::<Vec<_>>(),
            [KekGeneration::new(1)]
        );
        assert!(key.credential.len() <= LINE_LEN_MAX);
        assert_eq!(key.credential.capacity(), LINE_LEN_MAX, "it grew");
    }

    #[test]
    fn two_new_master_keys_differ_and_each_knows_itself_alone() {
        let [first, second] = [(); 2].map(|()| NewMasterKey::generate().expect("generated"));
        assert!(first.is_held_by(first.expose_credential()));
        assert!(!first.is_held_by(second.expose_credential()));
        let content = first.expose_credential();
        assert!(!first.is_held_by(&content[..content.len() - 1]));
        assert!(!first.is_held_by(b""));
    }
}
