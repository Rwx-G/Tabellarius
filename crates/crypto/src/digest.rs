//! Digests of public data.

use aws_lc_rs::digest::{Context, SHA256, SHA256_OUTPUT_LEN, SHA512, SHA512_OUTPUT_LEN, digest};

/// The SHA-256 digest of `data`, which is public.
pub fn sha256(data: &[u8]) -> [u8; SHA256_OUTPUT_LEN] {
    let mut bytes = [0; SHA256_OUTPUT_LEN];
    bytes.copy_from_slice(digest(&SHA256, data).as_ref());
    bytes
}

/// The SHA-256 digest of public data that comes in pieces.
///
/// ```
/// use tabellarius_crypto::{Sha256Hasher, sha256};
///
/// let mut hasher = Sha256Hasher::default();
/// hasher.update(b"a");
/// hasher.update(b"bc");
/// assert_eq!(hasher.finish(), sha256(b"abc"));
/// ```
#[derive(Clone)]
pub struct Sha256Hasher(Context);

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self(Context::new(&SHA256))
    }
}

impl Sha256Hasher {
    /// Adds the next `piece`.
    pub fn update(&mut self, piece: &[u8]) {
        self.0.update(piece);
    }

    /// The digest of the pieces, that of nothing when there was none.
    pub fn finish(self) -> [u8; SHA256_OUTPUT_LEN] {
        let mut bytes = [0; SHA256_OUTPUT_LEN];
        bytes.copy_from_slice(self.0.finish().as_ref());
        bytes
    }
}

/// The SHA-512 digest of `data`, which is public.
pub fn sha512(data: &[u8]) -> [u8; SHA512_OUTPUT_LEN] {
    let mut bytes = [0; SHA512_OUTPUT_LEN];
    bytes.copy_from_slice(digest(&SHA512, data).as_ref());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 180-2, appendices B.1 and C.1.
    #[test]
    fn the_digests_are_those_of_the_standard() {
        let short = sha256(b"abc");
        assert_eq!(short[..4], [0xba, 0x78, 0x16, 0xbf]);
        assert_eq!(short[28..], [0xf2, 0x00, 0x15, 0xad]);
        // RFC 6376, section 3.4.4, gives this one of an empty body, in base64.
        let empty = Sha256Hasher::default().finish();
        assert_eq!(empty, sha256(b""));
        assert_eq!(empty[..4], [0xe3, 0xb0, 0xc4, 0x42]);
        let long = sha512(b"abc");
        assert_eq!(long[..4], [0xdd, 0xaf, 0x35, 0xa1]);
        assert_eq!(long[60..], [0xa5, 0x4c, 0xa4, 0x9f]);
    }
}
