//! Wrapped keys: the only form in which a DEK or a blob-id key leaves the
//! crate. The byte format is documented on the crate root.

use std::fmt;

use crate::closed::closed_enum;
use crate::error::CryptoError;
use crate::handle::{NONCE_LEN, SealAlgorithm, TAG_LEN};
use crate::kdf::KEY_LEN;
use crate::master_key::KekGeneration;

const FORMAT_VERSION: u8 = 1;
const ALGORITHM: SealAlgorithm = SealAlgorithm::Aes256GcmSiv;
/// Bytes of a stored [`KeyGeneration`].
pub const KEY_GENERATION_BYTES: usize = 3;
pub(crate) const HEADER_LEN: usize = 1 + 1 + 1 + 4 + KEY_GENERATION_BYTES;
pub(crate) const SEALED_LEN: usize = KEY_LEN + TAG_LEN;

/// Length of a wrapped key in bytes.
pub const WRAPPED_KEY_LEN: usize = HEADER_LEN + NONCE_LEN + SEALED_LEN;

closed_enum! {
    /// What a wrapped key is. The value is the kind's code in the wrapped
    /// form; the kind is part of the associated data, so a wrapped key
    /// cannot be passed off as another kind.
    ///
    /// The codes of the kinds stored in `server.keys` are also its entry
    /// kinds (story 1.10). Code 3 is reserved there for the audit checkpoint
    /// signing key (story 12.8), which has no kind here yet.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum KeyKind: u8 {
        /// The server DEK (`global.db`, `queue.db`, `queue/blobs/`, server
        /// token and URL keys, audit MAC); stored only in `server.keys`.
        ServerDek => 1,
        /// The server lookup key: the HMAC key of permanent lookup records
        /// (AD-9 Keyed lookups), stored only in `server.keys`; it never
        /// rotates.
        ServerLookupKey => 2,
        /// One generation of an account's DEK.
        AccountDek => 4,
        /// The DEK of `shadow/`.
        ShadowDek => 5,
        /// An account's blob-id key: the HMAC key of its blob ids, which
        /// never rotates.
        BlobIdKey => 6,
    }
}

impl KeyKind {
    /// The kind's code in stored headers.
    pub const fn code(self) -> u8 {
        self.value()
    }

    pub(crate) fn from_code(code: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.code() == code)
    }

    /// Whether working keys are derived from this kind of key. A kind
    /// that is not a DEK is used directly as a MAC key and never rotates:
    /// its generation is always 0.
    pub const fn is_dek(self) -> bool {
        match self {
            KeyKind::ServerDek | KeyKind::AccountDek | KeyKind::ShadowDek => true,
            KeyKind::ServerLookupKey | KeyKind::BlobIdKey => false,
        }
    }
}

impl fmt::Display for KeyKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            KeyKind::ServerDek => "server DEK",
            KeyKind::ServerLookupKey => "server lookup key",
            KeyKind::AccountDek => "account DEK",
            KeyKind::ShadowDek => "shadow DEK",
            KeyKind::BlobIdKey => "blob-id key",
        })
    }
}

/// The generation of a DEK or blob-id key: 24 bits, the width of the page
/// format's generation (spike S2), so a page names its key in 3 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyGeneration(u32);

impl KeyGeneration {
    /// The largest generation that fits in 24 bits.
    pub const MAX: u32 = (1 << (8 * KEY_GENERATION_BYTES)) - 1;

    /// A generation, refused when it does not fit in 24 bits.
    pub const fn new(value: u32) -> Result<Self, CryptoError> {
        if value > Self::MAX {
            return Err(CryptoError::GenerationTooLarge(value));
        }
        Ok(Self(value))
    }

    /// The generation as a number.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The generation as stored in a header or a page: 24 bits,
    /// big-endian.
    pub fn to_be_bytes(self) -> [u8; KEY_GENERATION_BYTES] {
        let [_, high, middle, low] = self.0.to_be_bytes();
        [high, middle, low]
    }

    /// Reads a generation stored by [`KeyGeneration::to_be_bytes`]; every
    /// 24-bit value is a generation.
    pub fn from_be_bytes([high, middle, low]: [u8; KEY_GENERATION_BYTES]) -> Self {
        Self(u32::from_be_bytes([0, high, middle, low]))
    }
}

impl fmt::Display for KeyGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// A DEK or blob-id key sealed under one KEK generation. It holds
/// ciphertext only, so it may be stored, cloned and formatted; `Debug`
/// shows its header fields, not its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedKey {
    kind: KeyKind,
    kek_generation: KekGeneration,
    key_generation: KeyGeneration,
    nonce: [u8; NONCE_LEN],
    sealed: [u8; SEALED_LEN],
}

impl WrappedKey {
    pub(crate) fn from_parts(
        kind: KeyKind,
        kek_generation: KekGeneration,
        key_generation: KeyGeneration,
        nonce: [u8; NONCE_LEN],
        sealed: [u8; SEALED_LEN],
    ) -> Self {
        Self {
            kind,
            kek_generation,
            key_generation,
            nonce,
            sealed,
        }
    }

    /// The kind of the wrapped key.
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The KEK generation it is sealed under.
    pub fn kek_generation(&self) -> KekGeneration {
        self.kek_generation
    }

    /// The generation of the wrapped key itself, unchanged by a re-wrap.
    pub fn key_generation(&self) -> KeyGeneration {
        self.key_generation
    }

    pub(crate) fn nonce(&self) -> [u8; NONCE_LEN] {
        self.nonce
    }

    pub(crate) fn sealed(&self) -> [u8; SEALED_LEN] {
        self.sealed
    }

    /// The header fields, which open the encoding and lead the associated
    /// data.
    pub(crate) fn header(
        kind: KeyKind,
        kek_generation: KekGeneration,
        key_generation: KeyGeneration,
    ) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[0] = FORMAT_VERSION;
        header[1] = ALGORITHM.code();
        header[2] = kind.code();
        header[3..7].copy_from_slice(&kek_generation.get().to_be_bytes());
        header[7..].copy_from_slice(&key_generation.to_be_bytes());
        header
    }

    /// The associated data of the seal: the header, then the context.
    pub(crate) fn associated_data(
        kind: KeyKind,
        kek_generation: KekGeneration,
        key_generation: KeyGeneration,
        context: &[u8],
    ) -> Vec<u8> {
        let mut associated_data = Vec::with_capacity(HEADER_LEN + context.len());
        associated_data.extend_from_slice(&Self::header(kind, kek_generation, key_generation));
        associated_data.extend_from_slice(context);
        associated_data
    }

    /// The encoded form, version 1.
    pub fn to_bytes(&self) -> [u8; WRAPPED_KEY_LEN] {
        let mut bytes = [0u8; WRAPPED_KEY_LEN];
        bytes[..HEADER_LEN].copy_from_slice(&Self::header(
            self.kind,
            self.kek_generation,
            self.key_generation,
        ));
        bytes[HEADER_LEN..HEADER_LEN + NONCE_LEN].copy_from_slice(&self.nonce);
        bytes[HEADER_LEN + NONCE_LEN..].copy_from_slice(&self.sealed);
        bytes
    }

    /// Decodes the encoded form. Only the layout is checked here; whether
    /// the key opens is known when it is unwrapped.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: &[u8; WRAPPED_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::WrappedKeyLength(bytes.len()))?;
        let (header, rest) = bytes.split_at(HEADER_LEN);
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        if header[0] != FORMAT_VERSION {
            return Err(CryptoError::UnknownVersion(header[0]));
        }
        if header[1] != ALGORITHM.code() {
            return Err(CryptoError::UnknownAlgorithm(header[1]));
        }
        let kind = KeyKind::from_code(header[2]).ok_or(CryptoError::UnknownKind(header[2]))?;
        let kek_generation = KekGeneration::new(u32::from_be_bytes([
            header[3], header[4], header[5], header[6],
        ]));
        let key_generation = KeyGeneration::from_be_bytes([header[7], header[8], header[9]]);
        let mut wrapped = Self {
            kind,
            kek_generation,
            key_generation,
            nonce: [0u8; NONCE_LEN],
            sealed: [0u8; SEALED_LEN],
        };
        wrapped.nonce.copy_from_slice(nonce);
        wrapped.sealed.copy_from_slice(sealed);
        Ok(wrapped)
    }
}

impl fmt::Debug for WrappedKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WrappedKey")
            .field("kind", &self.kind)
            .field("kek_generation", &self.kek_generation)
            .field("key_generation", &self.key_generation)
            .finish_non_exhaustive()
    }
}
