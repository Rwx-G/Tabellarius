//! Opaque working-key handles.
//!
//! A handle owns only an aws-lc key object, and its zeroization on drop
//! is aws-lc's: the AEAD context of a [`SealKey`] is allocated by aws-lc
//! and freed with `OPENSSL_free`, which cleanses it, and the HMAC context
//! of a [`MacKey`] is cleansed by `HMAC_CTX_cleanup`. Checked on
//! aws-lc-sys 0.48.0; re-check on each aws-lc-sys bump (CONTRIBUTING,
//! Code Quality). The bytes a handle is built from live in a zeroizing
//! buffer that is dropped once the handle exists.

use aws_lc_rs::aead::{AES_256_GCM, AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{constant_time, hmac, rand};
use zeroize::Zeroizing;

use crate::closed::closed_enum;
use crate::error::CryptoError;
use crate::kdf::KEY_LEN;

/// Length of an AEAD nonce, drawn at random by [`SealKey::seal`]. Random
/// 96-bit nonces bound how many seals one key may make: about 2^32 for
/// AES-256-GCM (NIST SP 800-38D, section 8.3); AES-256-GCM-SIV only
/// reveals equal plaintexts on a collision, and page keys follow the seal
/// budget of spike S2. Blob chunks do not draw nonces: each blob has its
/// own key and numbers its chunks.
pub const NONCE_LEN: usize = 12;
/// Length of the AEAD tag appended to every sealed value.
pub const TAG_LEN: usize = 16;
/// Length of an HMAC-SHA-256 tag.
pub const MAC_TAG_LEN: usize = 32;
/// Length of an HMAC-SHA-256 tag cut to its start (RFC 2104, section 5), for a
/// text with little room: 128 bits, out of reach of guesses.
pub const SHORT_MAC_TAG_LEN: usize = 16;

closed_enum! {
    /// The AEAD algorithm of a [`SealKey`], fixed by its label. The value
    /// is the algorithm's code in every stored header that names one (the
    /// wrapped key, the blob header), so one code means one algorithm
    /// across formats.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SealAlgorithm: u8 {
        /// AES-256-GCM-SIV: database pages (spike S2) and wrapped keys.
        Aes256GcmSiv => 1,
        /// AES-256-GCM: blob chunks (AD-9 Items).
        Aes256Gcm => 2,
    }
}

impl SealAlgorithm {
    /// The algorithm's code in stored headers.
    pub const fn code(self) -> u8 {
        self.value()
    }
}

/// An AEAD working key. It exposes no bytes, cannot be formatted or
/// cloned, and its key is cleansed on drop.
///
/// ```
/// fn takes_a_handle(_key: &tabellarius_crypto::SealKey) {}
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(key: &tabellarius_crypto::SealKey) -> String {
///     format!("{key:?}")
/// }
/// ```
///
/// Reading its bytes does not compile:
///
/// ```compile_fail
/// fn bytes(key: &tabellarius_crypto::SealKey) -> &[u8] {
///     key.as_ref()
/// }
/// ```
///
/// ```compile_fail
/// fn bytes(key: &tabellarius_crypto::SealKey) -> &[u8] {
///     &key[..]
/// }
/// ```
///
/// Copying it does not compile:
///
/// ```compile_fail
/// fn copy(key: &tabellarius_crypto::SealKey) -> tabellarius_crypto::SealKey {
///     key.clone()
/// }
/// ```
pub struct SealKey {
    algorithm: SealAlgorithm,
    key: LessSafeKey,
}

impl SealKey {
    pub(crate) fn new(
        algorithm: SealAlgorithm,
        bytes: &[u8; KEY_LEN],
    ) -> Result<Self, CryptoError> {
        let provider_algorithm = match algorithm {
            SealAlgorithm::Aes256GcmSiv => &AES_256_GCM_SIV,
            SealAlgorithm::Aes256Gcm => &AES_256_GCM,
        };
        let key = LessSafeKey::new(UnboundKey::new(provider_algorithm, bytes)?);
        Ok(Self { algorithm, key })
    }

    /// The AEAD algorithm of this key.
    pub fn algorithm(&self) -> SealAlgorithm {
        self.algorithm
    }

    /// Seals `in_out` in place under a fresh random nonce, appends the tag
    /// and returns the nonce, which the caller stores beside the value.
    pub fn seal(
        &self,
        associated_data: &[u8],
        in_out: &mut Vec<u8>,
    ) -> Result<[u8; NONCE_LEN], CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce)?;
        self.seal_with_nonce(&nonce, associated_data, in_out)?;
        Ok(nonce)
    }

    /// Seals under a nonce the crate supplies: the random one of
    /// [`SealKey::seal`], or a fixed one in known-answer tests.
    pub(crate) fn seal_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        in_out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        self.key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(associated_data),
            in_out,
        )?;
        Ok(())
    }

    /// Seals `in_out` in place under a nonce the crate supplies and
    /// returns the tag, for formats that place the tag themselves in a
    /// buffer that must not grow (blob chunks).
    pub(crate) fn seal_in_place_separate_tag(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        let tag = self.key.seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(associated_data),
            in_out,
        )?;
        let mut tag_bytes = [0u8; TAG_LEN];
        tag_bytes.copy_from_slice(tag.as_ref());
        Ok(tag_bytes)
    }

    /// Opens `in_out` in place against a tag stored apart from it, for
    /// formats that place the tag themselves (database pages).
    pub(crate) fn open_in_place_separate_tag(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        tag: &[u8; TAG_LEN],
        in_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.key
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(associated_data),
                tag,
                in_out,
            )
            .map(drop)
            .map_err(|_| CryptoError::Authentication)
    }

    /// Opens a value sealed by [`SealKey::seal`] (ciphertext then tag) in
    /// place and returns the plaintext part of `in_out`. Input shorter than
    /// the tag fails with [`CryptoError::SealedTooShort`]; any other key,
    /// nonce or associated data, or any damaged byte, fails with
    /// [`CryptoError::Authentication`].
    pub fn open<'in_out>(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        in_out: &'in_out mut [u8],
    ) -> Result<&'in_out mut [u8], CryptoError> {
        if in_out.len() < TAG_LEN {
            return Err(CryptoError::SealedTooShort(in_out.len()));
        }
        self.key
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(associated_data),
                in_out,
            )
            .map_err(|_| CryptoError::Authentication)
    }
}

/// An HMAC-SHA-256 working key. It exposes no bytes, cannot be formatted
/// or cloned, and its key is cleansed on drop.
///
/// ```
/// fn takes_a_handle(_key: &tabellarius_crypto::MacKey) {}
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(key: &tabellarius_crypto::MacKey) -> String {
///     format!("{key:?}")
/// }
/// ```
///
/// Reading its bytes does not compile:
///
/// ```compile_fail
/// fn bytes(key: &tabellarius_crypto::MacKey) -> &[u8] {
///     key.as_ref()
/// }
/// ```
///
/// ```compile_fail
/// fn bytes(key: &tabellarius_crypto::MacKey) -> &[u8] {
///     &key[..]
/// }
/// ```
///
/// Copying it does not compile:
///
/// ```compile_fail
/// fn copy(key: &tabellarius_crypto::MacKey) -> tabellarius_crypto::MacKey {
///     key.clone()
/// }
/// ```
pub struct MacKey {
    key: hmac::Key,
}

impl MacKey {
    pub(crate) fn new(bytes: &[u8; KEY_LEN]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, bytes),
        }
    }

    /// Draws a key that is derived from nothing and stored nowhere: once it
    /// is dropped, nobody can compute its tags again.
    pub fn ephemeral() -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        rand::fill(bytes.as_mut())?;
        Ok(Self::new(&bytes))
    }

    /// The HMAC-SHA-256 tag of `data`.
    pub fn sign(&self, data: &[u8]) -> [u8; MAC_TAG_LEN] {
        let mut tag = [0u8; MAC_TAG_LEN];
        tag.copy_from_slice(hmac::sign(&self.key, data).as_ref());
        tag
    }

    /// Checks `tag` against `data` in constant time; a mismatch fails with
    /// [`CryptoError::Authentication`].
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> Result<(), CryptoError> {
        hmac::verify(&self.key, data, tag).map_err(|_| CryptoError::Authentication)
    }

    /// The first [`SHORT_MAC_TAG_LEN`] bytes of [`MacKey::sign`].
    pub fn sign_short(&self, data: &[u8]) -> [u8; SHORT_MAC_TAG_LEN] {
        let mut tag = [0u8; SHORT_MAC_TAG_LEN];
        tag.copy_from_slice(&self.sign(data)[..SHORT_MAC_TAG_LEN]);
        tag
    }

    /// Checks a tag of [`MacKey::sign_short`] as [`MacKey::verify`] checks a
    /// whole one, which refuses those that are cut.
    pub fn verify_short(
        &self,
        data: &[u8],
        tag: &[u8; SHORT_MAC_TAG_LEN],
    ) -> Result<(), CryptoError> {
        constant_time::verify_slices_are_equal(&self.sign_short(data), tag)
            .map_err(|_| CryptoError::Authentication)
    }

    /// Starts an HMAC-SHA-256 over data that arrives in pieces: the tag of
    /// the concatenated pieces equals [`MacKey::sign`] over the whole.
    pub fn incremental(&self) -> IncrementalMac {
        IncrementalMac {
            context: hmac::Context::with_key(&self.key),
        }
    }
}

/// An HMAC-SHA-256 in progress, from [`MacKey::incremental`]. Like the key
/// it comes from, it cannot be formatted or cloned, and aws-lc cleanses its
/// state on drop.
///
/// ```compile_fail
/// fn show(mac: &tabellarius_crypto::IncrementalMac) -> String {
///     format!("{mac:?}")
/// }
/// ```
///
/// ```compile_fail
/// fn copy(mac: &tabellarius_crypto::IncrementalMac) -> tabellarius_crypto::IncrementalMac {
///     mac.clone()
/// }
/// ```
pub struct IncrementalMac {
    context: hmac::Context,
}

impl IncrementalMac {
    /// Adds the next piece of data.
    pub fn update(&mut self, data: &[u8]) {
        self.context.update(data);
    }

    /// The tag of every piece given, in order.
    pub fn finish(self) -> [u8; MAC_TAG_LEN] {
        let mut tag = [0u8; MAC_TAG_LEN];
        tag.copy_from_slice(self.context.sign().as_ref());
        tag
    }
}
