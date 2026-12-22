//! HKDF-SHA-256, the one key derivation of the crate.

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::hkdf;

/// Every key of the hierarchy is 256 bits.
pub(crate) const KEY_LEN: usize = 32;

struct KeyLength;

impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// HKDF-SHA-256 of `input_key` with `salt`, expanded with the
/// concatenation of `info` into `output`, a zeroizing buffer the caller
/// owns, so the derived key is never moved.
pub(crate) fn hkdf_sha256(
    salt: &[u8],
    input_key: &[u8; KEY_LEN],
    info: &[&[u8]],
    output: &mut [u8; KEY_LEN],
) -> Result<(), Unspecified> {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(input_key)
        .expand(info, KeyLength)?
        .fill(output)
}
