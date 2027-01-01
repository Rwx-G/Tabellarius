//! The private keys that sign mail (DKIM, RFC 6376 and RFC 8463): made here or
//! read from a file, stored only sealed, used through an opaque handle.

use aws_lc_rs::digest::{self, SHA256, SHA256_OUTPUT_LEN};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rand;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::limits::{DKIM_RSA_BITS_MAX, DKIM_RSA_BITS_MIN};
use zeroize::Zeroizing;

use crate::blob::{open_item, seal_item};
use crate::der;
use crate::dkim_file::{self, DkimKeyRefused, Form};
use crate::error::{BlobError, CryptoError};
use crate::keyring::Keyring;

/// What the context of a sealed key begins with, so that a key never opens as
/// another kind of item of the same row.
const LABEL: &[u8] = b"tabellarius dkim key v1\0";

/// Bytes of what a [`DkimProbe`] signs.
const PROBE_BYTES: usize = 32;

/// The code of `key_type` in the sealed form, never changed.
const fn code(key_type: DkimKeyType) -> u8 {
    match key_type {
        DkimKeyType::Ed25519 => 1,
        DkimKeyType::Rsa => 2,
    }
}

/// A private key that signs mail. It cannot be formatted, cloned or exported,
/// and aws-lc cleanses it when the handle is dropped.
///
/// ```
/// use tabellarius_crypto::DkimKey;
/// use tabellarius_types::dkim::DkimKeyType;
///
/// let key = DkimKey::generate(DkimKeyType::Ed25519)?;
/// let signature = key.sign_digest(&[0; 32])?;
/// assert_eq!(signature.len(), 64);
/// # Ok::<(), tabellarius_crypto::CryptoError>(())
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(key: &tabellarius_crypto::DkimKey) -> String {
///     format!("{key:?}")
/// }
/// ```
///
/// Copying it does not compile:
///
/// ```compile_fail
/// fn copy(key: &tabellarius_crypto::DkimKey) -> tabellarius_crypto::DkimKey {
///     key.clone()
/// }
/// ```
///
/// Reading its bytes does not compile:
///
/// ```compile_fail
/// fn bytes(key: &tabellarius_crypto::DkimKey) -> &[u8] {
///     key.as_ref()
/// }
/// ```
pub struct DkimKey {
    pair: Pair,
    bits: u32,
    public_key: DkimPublicKey,
}

enum Pair {
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

impl DkimKey {
    /// A new random key, an RSA one of [`DKIM_RSA_BITS_MIN`]. That takes long
    /// enough, up to a second or so, to be done on a thread that may block.
    pub fn generate(key_type: DkimKeyType) -> Result<Self, CryptoError> {
        let pair = match key_type {
            DkimKeyType::Ed25519 => Pair::Ed25519(Ed25519KeyPair::generate()?),
            DkimKeyType::Rsa => Pair::Rsa(RsaKeyPair::generate(KeySize::Rsa2048)?),
        };
        Self::of(pair)
    }

    /// The key in `file`, the content of a file in PEM (RFC 7468) with one block,
    /// `PRIVATE KEY` or `RSA PRIVATE KEY`, or why the server cannot sign with it. Text
    /// around the block is ignored. What is copied of `file` is wiped; `file` is
    /// for the caller to wipe.
    ///
    /// ```
    /// use tabellarius_crypto::{DkimKey, DkimKeyRefused};
    ///
    /// let refused = DkimKey::from_pem(b"v=DKIM1; k=rsa").err();
    /// assert_eq!(refused, Some(DkimKeyRefused::NoPem));
    /// ```
    pub fn from_pem(file: &[u8]) -> Result<Self, DkimKeyRefused> {
        let (form, document) = dkim_file::read(file)?;
        let (key_type, rsa) = match form {
            Form::Pkcs1 => (DkimKeyType::Rsa, &document[..]),
            Form::Pkcs8 => {
                let (algorithm, key) =
                    der::private_key_info(&document).ok_or(DkimKeyRefused::Malformed)?;
                match algorithm {
                    der::RSA_ENCRYPTION => (DkimKeyType::Rsa, key),
                    der::ED25519 => (DkimKeyType::Ed25519, key),
                    _ => return Err(DkimKeyRefused::OtherAlgorithm),
                }
            }
        };
        let pair = match key_type {
            DkimKeyType::Ed25519 => Ed25519KeyPair::from_pkcs8(&document).map(Pair::Ed25519),
            DkimKeyType::Rsa => {
                // Before the library, which refuses a short one without its size.
                let bits = der::rsa_private_key_bits(rsa).ok_or(DkimKeyRefused::Malformed)?;
                if bits < DKIM_RSA_BITS_MIN {
                    return Err(DkimKeyRefused::ShortRsa { bits });
                }
                if bits > DKIM_RSA_BITS_MAX {
                    return Err(DkimKeyRefused::LongRsa { bits });
                }
                RsaKeyPair::from_der(rsa).map(Pair::Rsa)
            }
        };
        let pair = pair.map_err(|_| DkimKeyRefused::Inconsistent)?;
        let key = Self::of(pair).map_err(|_| DkimKeyRefused::Inconsistent)?;
        // The library takes an RSA key whose factors are no primes, and then
        // cannot sign with it.
        key.probe().map_err(|_| DkimKeyRefused::Inconsistent)?;
        Ok(key)
    }

    fn of(pair: Pair) -> Result<Self, CryptoError> {
        let (key_type, bits, bytes) = match &pair {
            Pair::Ed25519(pair) => {
                let public_key = pair.public_key().as_ref();
                let bits = 8 * public_key.len() as u32;
                (DkimKeyType::Ed25519, bits, public_key.to_vec())
            }
            Pair::Rsa(pair) => {
                let public_key = pair.public_key();
                let bits = der::rsa_public_key_bits(public_key.as_ref())
                    .ok_or(CryptoError::NotADkimKey)?;
                let info: PublicKeyX509Der<'_> = public_key.as_der()?;
                (DkimKeyType::Rsa, bits, info.as_ref().to_vec())
            }
        };
        Ok(Self {
            pair,
            bits,
            public_key: DkimPublicKey::new(key_type, bytes),
        })
    }

    /// Its type.
    pub fn key_type(&self) -> DkimKeyType {
        self.public_key.key_type
    }

    /// Its size in bits: that of the modulus of an RSA key.
    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Its public key.
    pub fn public_key(&self) -> &DkimPublicKey {
        &self.public_key
    }

    /// The signature of what has the SHA-256 `digest`, as the tag `b=` holds it:
    /// RSASSA-PKCS1-v1_5 (RFC 6376, section 3.3.2), or Ed25519 over the digest
    /// itself (RFC 8463, section 3).
    pub fn sign_digest(&self, digest: &[u8; SHA256_OUTPUT_LEN]) -> Result<Vec<u8>, CryptoError> {
        match &self.pair {
            Pair::Ed25519(pair) => Ok(pair.try_sign(digest)?.as_ref().to_vec()),
            Pair::Rsa(pair) => {
                let digest = digest::Digest::import_less_safe(digest, &SHA256)?;
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign_digest(&RSA_PKCS1_SHA256, &digest, &mut signature)?;
                Ok(signature)
            }
        }
    }

    /// Signs something random, for whoever has to find out whether a DNS record
    /// holds the public key.
    pub fn probe(&self) -> Result<DkimProbe, CryptoError> {
        let mut signed = [0; PROBE_BYTES];
        rand::fill(&mut signed)?;
        let mut digest = [0; SHA256_OUTPUT_LEN];
        digest.copy_from_slice(digest::digest(&SHA256, &signed).as_ref());
        Ok(DkimProbe {
            key_type: self.key_type(),
            signed,
            signature: self.sign_digest(&digest)?,
        })
    }

    /// The key sealed under the newest generation of `keyring`, as an item
    /// ([`seal_item`]) of the row `context` names: the code of its type, then its
    /// PKCS#8 form.
    pub fn seal(&self, keyring: &Keyring, context: &[u8]) -> Result<Vec<u8>, BlobError> {
        let document: Pkcs8V1Der<'_> = match &self.pair {
            Pair::Ed25519(pair) => pair.as_der(),
            Pair::Rsa(pair) => pair.as_der(),
        }
        .map_err(CryptoError::from)?;
        // Wiped on drop by aws-lc-rs.
        let pkcs8 = document.as_ref();
        // Of its final size: growing would leave a copy behind.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(1 + pkcs8.len()));
        plaintext.push(code(self.key_type()));
        plaintext.extend_from_slice(pkcs8);
        seal_item(keyring, &[LABEL, context].concat(), &plaintext)
    }

    /// The key [`DkimKey::seal`] sealed with the same `context`.
    pub fn open(keyring: &Keyring, context: &[u8], sealed: &[u8]) -> Result<Self, BlobError> {
        let context = [LABEL, context].concat();
        let plaintext = Zeroizing::new(open_item(keyring, &context, sealed)?);
        let (&stored, pkcs8) = plaintext.split_first().ok_or(CryptoError::NotADkimKey)?;
        let key_type = DkimKeyType::ALL
            .into_iter()
            .find(|&key_type| code(key_type) == stored)
            .ok_or(CryptoError::NotADkimKey)?;
        let pair = match key_type {
            DkimKeyType::Ed25519 => Ed25519KeyPair::from_pkcs8(pkcs8).map(Pair::Ed25519),
            DkimKeyType::Rsa => RsaKeyPair::from_pkcs8(pkcs8).map(Pair::Rsa),
        };
        let pair = pair.map_err(|_| CryptoError::NotADkimKey)?;
        Ok(Self::of(pair)?)
    }
}

/// The public key of a [`DkimKey`], as its DNS record holds it. A table keeps
/// it, so that the record is known when the private key is gone or does not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimPublicKey {
    key_type: DkimKeyType,
    bytes: Vec<u8>,
}

impl DkimPublicKey {
    /// The key of `key_type` whose [`DkimPublicKey::as_bytes`] a table kept.
    pub fn new(key_type: DkimKeyType, bytes: Vec<u8>) -> Self {
        Self { key_type, bytes }
    }

    /// Its type.
    pub fn key_type(&self) -> DkimKeyType {
        self.key_type
    }

    /// The 32 bytes of an Ed25519 key (RFC 8463, section 4), and an RSA key as
    /// SubjectPublicKeyInfo.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The text of its DNS record (RFC 6376, section 3.6.1).
    pub fn record_text(&self) -> String {
        let key = STANDARD.encode(&self.bytes);
        format!("v=DKIM1; k={}; p={key}", self.key_type)
    }
}

/// Random bytes and the signature a [`DkimKey`] made of them. It says nothing of
/// the private key, and whoever has the right public one sees that it verifies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimProbe {
    key_type: DkimKeyType,
    signed: [u8; PROBE_BYTES],
    signature: Vec<u8>,
}

impl DkimProbe {
    /// The type of the key that signed.
    pub fn key_type(&self) -> DkimKeyType {
        self.key_type
    }

    /// What was signed, by its SHA-256 digest.
    pub fn signed(&self) -> &[u8] {
        &self.signed
    }

    /// The signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}
