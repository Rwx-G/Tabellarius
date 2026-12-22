//! Blob ids: HMAC-SHA-256 of the plaintext under the account's blob-id
//! key, rendered in lowercase base32 (RFC 4648 alphabet, no padding).

use std::fmt;
use std::io::{self, Read};
use std::str::FromStr;

use tabellarius_types::id::{ID256_BYTES, ID256_TEXT_LEN, Id256Error, parse_id256, write_id256};
use zeroize::Zeroizing;

use crate::blob::{CHUNK_LEN, read_retrying};
use crate::error::BlobIdError;
use crate::handle::{MAC_TAG_LEN, MacKey};

/// Length of a rendered blob id: 256 bits in 5-bit characters, rounded up,
/// the external form of every 256-bit id of `types`.
pub const BLOB_ID_LEN: usize = ID256_TEXT_LEN;

// A blob id is a MAC tag written as a 256-bit id of `types`.
const _: () = assert!(MAC_TAG_LEN == ID256_BYTES);

/// The id of a blob: the HMAC-SHA-256 of its plaintext under the account's
/// blob-id key ([`crate::MasterKeys::unwrap_blob_id_key`]). It depends on
/// the plaintext and that key only, so re-sealing a blob under a newer DEK
/// keeps its id, and the same plaintext in two accounts gets unrelated
/// ids. Without the key it reveals nothing about the plaintext's content,
/// with one deliberate exception: within one account, equal ids mean
/// equal plaintexts. The id is bound into the blob's final chunk, so a
/// blob opens only under its own id.
///
/// Its text form is [`BLOB_ID_LEN`] lowercase base32 characters (RFC 4648
/// alphabet, no padding); parsing accepts that form only.
///
/// ```
/// use tabellarius_crypto::BlobId;
///
/// let text = "a".repeat(tabellarius_crypto::BLOB_ID_LEN);
/// let id: BlobId = text.parse().expect("a blob id");
/// assert_eq!(id.to_string(), text);
/// assert!("A".repeat(tabellarius_crypto::BLOB_ID_LEN).parse::<BlobId>().is_err());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobId([u8; MAC_TAG_LEN]);

impl BlobId {
    pub(crate) fn from_mac(mac: [u8; MAC_TAG_LEN]) -> Self {
        Self(mac)
    }

    pub(crate) fn mac(&self) -> &[u8; MAC_TAG_LEN] {
        &self.0
    }

    /// The blob id of everything `plaintext` yields, read to its end.
    pub fn compute(blob_id_key: &MacKey, mut plaintext: impl Read) -> io::Result<Self> {
        let mut mac = blob_id_key.incremental();
        let mut buffer = Zeroizing::new(vec![0u8; CHUNK_LEN]);
        loop {
            let read = read_retrying(&mut plaintext, &mut buffer)?;
            if read == 0 {
                return Ok(Self(mac.finish()));
            }
            mac.update(&buffer[..read]);
        }
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_id256(&self.0, formatter)
    }
}

impl fmt::Debug for BlobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "BlobId({self})")
    }
}

impl FromStr for BlobId {
    type Err = BlobIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_id256(text).map(Self).map_err(|error| match error {
            Id256Error::Length(found) => BlobIdError::Length {
                expected: BLOB_ID_LEN,
                found,
            },
            Id256Error::Character { position } => BlobIdError::Character { position },
            Id256Error::Padding => BlobIdError::Padding,
        })
    }
}
