//! The digest by which a file is asked about.

use aws_lc_rs::digest::{Context, SHA256, SHA256_OUTPUT_LEN};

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
        let mut hasher = FileHasher::default();
        hasher.update(content);
        hasher.finish()
    }

    /// Its bytes.
    pub const fn as_bytes(&self) -> &[u8; SHA256_OUTPUT_LEN] {
        &self.0
    }
}

/// Makes the [`FileDigest`] of a file that is read by pieces.
///
/// ```
/// use tabellarius_crypto::{FileDigest, FileHasher};
///
/// let mut hasher = FileHasher::default();
/// hasher.update(b"a");
/// hasher.update(b"bc");
/// assert!(hasher.finish() == FileDigest::of(b"abc"));
/// ```
pub struct FileHasher {
    context: Context,
    is_empty: bool,
}

impl Default for FileHasher {
    fn default() -> Self {
        Self {
            context: Context::new(&SHA256),
            is_empty: true,
        }
    }
}

impl FileHasher {
    /// Goes on with the next `piece` of the content.
    pub fn update(&mut self, piece: &[u8]) {
        self.is_empty &= piece.is_empty();
        self.context.update(piece);
    }

    /// The digest of the pieces, none when there was nothing in them.
    pub fn finish(self) -> Option<FileDigest> {
        if self.is_empty {
            return None;
        }
        let mut bytes = [0; SHA256_OUTPUT_LEN];
        bytes.copy_from_slice(self.context.finish().as_ref());
        Some(FileDigest(bytes))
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
        let mut nothing = FileHasher::default();
        nothing.update(b"");
        assert!(nothing.finish().is_none());
    }
}
