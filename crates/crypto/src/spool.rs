//! The files of the spool, sealed under a key only this process has.

use aws_lc_rs::rand;
use tabellarius_types::id::{ID256_BYTES, write_id256};
use zeroize::Zeroizing;

use crate::error::{CryptoError, IntegrityError};
use crate::handle::{NONCE_LEN, SealAlgorithm, SealKey};
use crate::kdf::{KEY_LEN, hkdf_sha256};

const SPOOL_SALT: &[u8] = b"tabellarius spool";

/// The key of the spool: random, made when the process starts, and never
/// written anywhere. What a stopped process left in the spool cannot be read
/// by anybody, the next process included.
///
/// Like every key of this crate, it can be neither formatted nor cloned:
///
/// ```compile_fail
/// fn show(key: &tabellarius_crypto::SpoolKey) -> String {
///     format!("{key:?}")
/// }
/// ```
///
/// ```compile_fail
/// fn copy(key: &tabellarius_crypto::SpoolKey) -> tabellarius_crypto::SpoolKey {
///     key.clone()
/// }
/// ```
pub struct SpoolKey {
    key: Box<Zeroizing<[u8; KEY_LEN]>>,
}

impl SpoolKey {
    /// A new random key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        rand::fill(&mut key[..])?;
        Ok(Self { key })
    }

    /// Starts a file, with an id nobody else gets: the key of the file is
    /// derived from it, so no two files share one, and the counter of the
    /// chunks can serve as the nonce.
    pub fn new_file(&self) -> Result<SpoolSealer, CryptoError> {
        let mut id = [0u8; ID256_BYTES];
        rand::fill(&mut id)?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        hkdf_sha256(SPOOL_SALT, &self.key, &[&id], &mut key)?;
        Ok(SpoolSealer {
            id,
            key: SealKey::new(SealAlgorithm::Aes256Gcm, &key)?,
            next_chunk: 0,
        })
    }
}

/// Seals the chunks of one file of the spool, in order. Each is the
/// ciphertext, then a tag of [`TAG_LEN`](crate::TAG_LEN) bytes. The caller chooses the
/// lengths of the chunks and keeps them, since nothing else is in the file.
pub struct SpoolSealer {
    id: [u8; ID256_BYTES],
    key: SealKey,
    next_chunk: u64,
}

impl SpoolSealer {
    /// The id of the file as text: letters and digits, so that it can name
    /// the file.
    pub fn id(&self) -> String {
        let mut text = String::new();
        // Writing to a `String` does not fail.
        let _ = write_id256(&self.id, &mut text);
        text
    }

    /// Seals `chunk` in place, its tag added at its end, as one that others
    /// follow.
    pub fn seal(&mut self, chunk: &mut Vec<u8>) -> Result<(), CryptoError> {
        self.seal_at_its_place(chunk, false)
    }

    /// Seals `chunk` as the last one, which may be empty, and gives what
    /// opens the file.
    pub fn finish(mut self, chunk: &mut Vec<u8>) -> Result<SpoolOpener, CryptoError> {
        self.seal_at_its_place(chunk, true)?;
        Ok(SpoolOpener { key: self.key })
    }

    fn seal_at_its_place(&mut self, chunk: &mut Vec<u8>, is_last: bool) -> Result<(), CryptoError> {
        // Taken before the chunk is sealed: a nonce serves once, whatever
        // comes of the chunk.
        let index = self.next_chunk;
        self.next_chunk += 1;
        let tag = self.key.seal_in_place_separate_tag(
            &nonce(index),
            &[u8::from(is_last)],
            chunk.as_mut_slice(),
        )?;
        chunk.extend_from_slice(&tag);
        Ok(())
    }
}

/// Opens the chunks of one file of the spool, in any order and as often as
/// asked.
pub struct SpoolOpener {
    key: SealKey,
}

impl SpoolOpener {
    /// Opens in place `sealed`, the chunk number `index` of the file from 0,
    /// and gives its plaintext. A chunk that was changed, cut short, moved,
    /// taken from another file, or last where it should not be is refused.
    pub fn open<'chunk>(
        &self,
        index: u64,
        is_last: bool,
        sealed: &'chunk mut [u8],
    ) -> Result<&'chunk [u8], IntegrityError> {
        self.key
            .open(&nonce(index), &[u8::from(is_last)], sealed)
            .map(|plaintext| &*plaintext)
            .map_err(|_| IntegrityError::Chunk { index })
    }
}

fn nonce(index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[NONCE_LEN - size_of::<u64>()..].copy_from_slice(&index.to_be_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::TAG_LEN;

    const FIRST: &[u8] = b"the first chunk";
    const LAST: &[u8] = b"the last";

    /// A file of two chunks, and what opens it.
    fn two_chunks(key: &SpoolKey) -> ([Vec<u8>; 2], SpoolOpener) {
        let mut sealer = key.new_file().expect("a file");
        let (mut first, mut last) = (FIRST.to_vec(), LAST.to_vec());
        sealer.seal(&mut first).expect("sealed");
        let opener = sealer.finish(&mut last).expect("sealed");
        ([first, last], opener)
    }

    #[test]
    fn a_file_opens_again_and_shows_nothing() {
        let key = SpoolKey::generate().expect("a key");
        let ([first, last], opener) = two_chunks(&key);
        for (index, sealed, plaintext) in [(0, &first, FIRST), (1, &last, LAST)] {
            assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);
            assert!(!sealed.windows(4).any(|part| part == &plaintext[..4]));
            for _ in 0..2 {
                let mut sealed = sealed.clone();
                let opened = opener.open(index, index == 1, &mut sealed);
                assert_eq!(opened.expect("opened"), plaintext);
            }
        }
    }

    #[test]
    fn a_chunk_opens_only_as_it_was_and_where_it_was() {
        let key = SpoolKey::generate().expect("a key");
        let ([first, last], opener) = two_chunks(&key);
        let ([of_another, _], _) = two_chunks(&key);
        let refuses = |index, is_last, sealed: &[u8]| {
            let refused = opener.open(index, is_last, &mut sealed.to_vec()).err();
            assert_eq!(refused, Some(IntegrityError::Chunk { index }));
        };
        refuses(1, false, &first);
        refuses(0, true, &first);
        refuses(1, false, &last);
        refuses(0, true, &last);
        refuses(0, false, &of_another);
        refuses(0, false, &first[..first.len() - 1]);
        refuses(0, false, &first[..TAG_LEN - 1]);
        for position in 0..first.len() {
            let mut changed = first.clone();
            changed[position] ^= 1;
            refuses(0, false, &changed);
        }
    }

    #[test]
    fn two_files_and_two_keys_have_nothing_in_common() {
        let key = SpoolKey::generate().expect("a key");
        let other = SpoolKey::generate().expect("another");
        let (one, two) = (key.new_file().expect("one"), key.new_file().expect("two"));
        assert_ne!(one.id(), two.id());
        assert!(one.id().bytes().all(|byte| byte.is_ascii_alphanumeric()));

        // The same file under the key of another process.
        let mut sealer = key.new_file().expect("a file");
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        hkdf_sha256(SPOOL_SALT, &other.key, &[&sealer.id], &mut derived).expect("derived");
        let of_other = SpoolOpener {
            key: SealKey::new(SealAlgorithm::Aes256Gcm, &derived).expect("a key"),
        };
        let mut chunk = FIRST.to_vec();
        sealer.seal(&mut chunk).expect("sealed");
        assert!(of_other.open(0, false, &mut chunk).is_err());
    }
}
