//! Digests of public data.

use aws_lc_rs::digest::{SHA256, SHA256_OUTPUT_LEN, SHA512, SHA512_OUTPUT_LEN, digest};

/// The SHA-256 digest of `data`, which is public.
pub fn sha256(data: &[u8]) -> [u8; SHA256_OUTPUT_LEN] {
    let mut bytes = [0; SHA256_OUTPUT_LEN];
    bytes.copy_from_slice(digest(&SHA256, data).as_ref());
    bytes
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
        let long = sha512(b"abc");
        assert_eq!(long[..4], [0xdd, 0xaf, 0x35, 0xa1]);
        assert_eq!(long[60..], [0xa5, 0x4c, 0xa4, 0x9f]);
    }
}
