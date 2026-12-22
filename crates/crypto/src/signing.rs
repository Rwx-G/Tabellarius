//! Signing keys: made here, stored only sealed, used through an opaque
//! handle.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, KeyPair,
};
use zeroize::Zeroizing;

use crate::blob::{open_item, seal_item};
use crate::closed::closed_enum;
use crate::error::{BlobError, CryptoError};
use crate::keyring::Keyring;

closed_enum! {
    /// The algorithm of a [`SigningKey`]. The value is its code in the
    /// sealed form.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SigningKeyType: u8 {
        /// ECDSA on P-256 with SHA-256.
        EcdsaP256 => 1,
        /// ECDSA on P-384 with SHA-384.
        EcdsaP384 => 2,
    }
}

impl SigningKeyType {
    /// The name settings, tables and lists give it, never changed.
    pub const fn name(self) -> &'static str {
        match self {
            SigningKeyType::EcdsaP256 => "ecdsa-p256",
            SigningKeyType::EcdsaP384 => "ecdsa-p384",
        }
    }

    /// The type named `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|key_type| key_type.name() == name)
    }

    fn algorithm(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            SigningKeyType::EcdsaP256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
            SigningKeyType::EcdsaP384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
        }
    }
}

/// A private key that signs. It cannot be formatted or cloned, and aws-lc
/// cleanses it when the handle is dropped (`EVP_PKEY_free` clears the
/// private scalar).
///
/// ```
/// use tabellarius_crypto::{SigningKey, SigningKeyType};
///
/// let key = SigningKey::generate(SigningKeyType::EcdsaP256)?;
/// let signature = key.sign(b"message")?;
/// # assert!(!signature.is_empty());
/// # Ok::<(), tabellarius_crypto::CryptoError>(())
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(key: &tabellarius_crypto::SigningKey) -> String {
///     format!("{key:?}")
/// }
/// ```
///
/// Copying it does not compile:
///
/// ```compile_fail
/// fn copy(key: &tabellarius_crypto::SigningKey) -> tabellarius_crypto::SigningKey {
///     key.clone()
/// }
/// ```
///
/// Reading its bytes does not compile:
///
/// ```compile_fail
/// fn bytes(key: &tabellarius_crypto::SigningKey) -> &[u8] {
///     key.as_ref()
/// }
/// ```
pub struct SigningKey {
    key_type: SigningKeyType,
    pair: EcdsaKeyPair,
}

impl SigningKey {
    /// A new random key.
    pub fn generate(key_type: SigningKeyType) -> Result<Self, CryptoError> {
        Ok(Self {
            key_type,
            pair: EcdsaKeyPair::generate(key_type.algorithm())?,
        })
    }

    /// Its algorithm.
    pub fn key_type(&self) -> SigningKeyType {
        self.key_type
    }

    /// Its public key: the uncompressed point (SEC 1, section 2.3.3).
    pub fn public_key(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// The signature of `message` in ASN.1 (RFC 3279, section 2.2.3).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let signature = self.pair.sign(&SystemRandom::new(), message)?;
        Ok(signature.as_ref().to_vec())
    }

    /// The key sealed under the newest generation of `keyring`, as an item
    /// of `context` ([`seal_item`]): the code of its type, then its PKCS#8
    /// form.
    pub fn seal(&self, keyring: &Keyring, context: &[u8]) -> Result<Vec<u8>, BlobError> {
        let document = self.pair.to_pkcs8v1().map_err(CryptoError::from)?;
        let pkcs8 = document.as_ref();
        // Of its final size: growing would leave a copy behind.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(1 + pkcs8.len()));
        plaintext.push(self.key_type.value());
        plaintext.extend_from_slice(pkcs8);
        seal_item(keyring, context, &plaintext)
    }

    /// The key [`SigningKey::seal`] sealed with the same `context`.
    pub fn open(keyring: &Keyring, context: &[u8], sealed: &[u8]) -> Result<Self, BlobError> {
        let plaintext = Zeroizing::new(open_item(keyring, context, sealed)?);
        let (&code, pkcs8) = plaintext.split_first().ok_or(CryptoError::NotASigningKey)?;
        let key_type = SigningKeyType::ALL
            .iter()
            .copied()
            .find(|key_type| key_type.value() == code)
            .ok_or(CryptoError::NotASigningKey)?;
        let pair = EcdsaKeyPair::from_pkcs8(key_type.algorithm(), pkcs8)
            .map_err(|_| CryptoError::NotASigningKey)?;
        Ok(Self { key_type, pair })
    }

    /// Lends the PKCS#8 form of the key to `library`, for one that signs
    /// with a key of its own and takes no signer. The buffer is wiped when
    /// this returns; what `library` keeps is its own.
    pub fn lend_pkcs8<T>(&self, library: impl FnOnce(&[u8]) -> T) -> Result<T, CryptoError> {
        // Wiped on drop by aws-lc-rs.
        let document = self.pair.to_pkcs8v1()?;
        Ok(library(document.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, UnparsedPublicKey, VerificationAlgorithm,
    };

    use super::*;
    use crate::error::IntegrityError;
    use crate::kdf::KEY_LEN;
    use crate::working::Dek;
    use crate::wrapped::{KeyGeneration, KeyKind};

    fn verification(key_type: SigningKeyType) -> &'static dyn VerificationAlgorithm {
        match key_type {
            SigningKeyType::EcdsaP256 => &ECDSA_P256_SHA256_ASN1,
            SigningKeyType::EcdsaP384 => &ECDSA_P384_SHA384_ASN1,
        }
    }

    fn keyring() -> Keyring {
        let mut keyring = Keyring::new(KeyKind::ServerDek).expect("a DEK kind");
        let generation = KeyGeneration::new(1).expect("small");
        keyring
            .insert(Dek::new(
                KeyKind::ServerDek,
                generation,
                Box::new(Zeroizing::new([7; KEY_LEN])),
            ))
            .expect("inserted");
        keyring
    }

    #[test]
    fn a_key_opened_again_is_the_key_that_was_sealed() {
        let keyring = keyring();
        for &key_type in SigningKeyType::ALL {
            let key = SigningKey::generate(key_type).expect("generated");
            let sealed = key.seal(&keyring, b"row 1").expect("sealed");
            let opened = SigningKey::open(&keyring, b"row 1", &sealed).expect("opened");
            assert_eq!(opened.key_type(), key_type);
            assert_eq!(opened.public_key(), key.public_key());
            let signature = opened.sign(b"message").expect("signed");
            UnparsedPublicKey::new(verification(key_type), key.public_key())
                .verify(b"message", &signature)
                .expect("signed by the same key");
            key.lend_pkcs8(|pkcs8| {
                assert!(
                    !sealed.windows(16).any(|window| pkcs8[pkcs8.len() / 2..]
                        .windows(16)
                        .any(|part| part == window)),
                    "the sealed form shows the key"
                );
            })
            .expect("lent");
        }
    }

    #[test]
    fn a_sealed_key_opens_in_its_own_row_and_whole_only() {
        let keyring = keyring();
        let key = SigningKey::generate(SigningKeyType::EcdsaP256).expect("generated");
        let sealed = key.seal(&keyring, b"row 1").expect("sealed");
        assert!(matches!(
            SigningKey::open(&keyring, b"row 2", &sealed).err(),
            Some(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
        ));
        for at in 0..sealed.len() {
            let mut damaged = sealed.clone();
            damaged[at] ^= 1;
            assert!(
                SigningKey::open(&keyring, b"row 1", &damaged).is_err(),
                "byte {at}"
            );
        }
    }

    #[test]
    fn an_item_that_is_no_key_is_refused() {
        let keyring = keyring();
        let p256 = SigningKeyType::EcdsaP256.value();
        let key = SigningKey::generate(SigningKeyType::EcdsaP384).expect("generated");
        let of_another_type = key
            .lend_pkcs8(|pkcs8| [&[p256], pkcs8].concat())
            .expect("lent");
        for item in [&b""[..], &[p256], b"\x00nothing", &of_another_type] {
            let sealed = seal_item(&keyring, b"row", item).expect("sealed");
            assert!(matches!(
                SigningKey::open(&keyring, b"row", &sealed).err(),
                Some(BlobError::Key(CryptoError::NotASigningKey))
            ));
        }
    }

    #[test]
    fn types_keep_their_codes_and_names() {
        // Stored: neither ever changes.
        let stored: Vec<_> = SigningKeyType::ALL
            .iter()
            .map(|key_type| (key_type.value(), key_type.name()))
            .collect();
        assert_eq!(stored, [(1, "ecdsa-p256"), (2, "ecdsa-p384")]);
        for &key_type in SigningKeyType::ALL {
            assert_eq!(SigningKeyType::from_name(key_type.name()), Some(key_type));
        }
        assert_eq!(SigningKeyType::from_name("rsa"), None);
    }
}
