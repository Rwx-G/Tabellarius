//! The digest by which a file is asked about.

use aws_lc_rs::digest::{SHA256, SHA256_OUTPUT_LEN, digest};

/// The SHA-256 digest of the content of a file.
///
/// Hashing makes one and nothing else does, so what takes a digest cannot be
/// given the content, nor a name, by mistake.
///
/// ```compile_fail
/// let digest = tabellarius_crypto::FileDigest([0; 32]);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileDigest([u8; SHA256_OUTPUT_LEN]);

impl FileDigest {
    /// The digest of `content`. None when it is empty: every empty file has
    /// the same one, which some lists of malware hold.
    pub fn of(content: &[u8]) -> Option<Self> {
        if content.is_empty() {
            return None;
        }
        let mut bytes = [0; SHA256_OUTPUT_LEN];
        bytes.copy_from_slice(digest(&SHA256, content).as_ref());
        Some(Self(bytes))
    }

    /// Its bytes.
    pub const fn as_bytes(&self) -> &[u8; SHA256_OUTPUT_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_is_the_sha_256_of_the_content_and_an_empty_file_has_none() {
        let digest = FileDigest::of(b"abc").expect("one");
        // FIPS 180-2, appendix B.1.
        assert_eq!(digest.as_bytes()[..4], [0xba, 0x78, 0x16, 0xbf]);
        assert_eq!(digest.as_bytes()[28..], [0xf2, 0x00, 0x15, 0xad]);
        assert!(FileDigest::of(b"").is_none());
    }
}
