//! The hash of a chosen password in the list of breached passwords (FR-17).

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA1_OUTPUT_LEN, digest};
use tabellarius_types::limits::BREACHED_PASSWORD_ENTRY_BYTES;
use zeroize::Zeroizing;

const _: () = assert!(BREACHED_PASSWORD_ENTRY_BYTES <= SHA1_OUTPUT_LEN);

/// The SHA-1 of a password, for its lookup in the embedded list of breached
/// passwords and for nothing else: the list is derived from a corpus of
/// SHA-1 hashes. It is no way to store or to compare a password.
///
/// The hash tells a guessed password from a wrong one at no cost, so it is
/// wiped on drop, and cannot be formatted or cloned. The copy aws-lc-rs
/// returns it in is not this crate's to wipe (see the crate documentation).
///
/// ```
/// use tabellarius_crypto::BreachedPasswordHash;
///
/// let hash = BreachedPasswordHash::of("abc");
/// assert_eq!(hash.entry(), &[0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a]);
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail,E0277
/// fn show(hash: &tabellarius_crypto::BreachedPasswordHash) -> String {
///     format!("{hash:?}")
/// }
/// ```
///
/// Neither does cloning it:
///
/// ```compile_fail,E0277
/// fn cloned<T: Clone>() {}
/// cloned::<tabellarius_crypto::BreachedPasswordHash>();
/// ```
pub struct BreachedPasswordHash(Zeroizing<[u8; SHA1_OUTPUT_LEN]>);

impl BreachedPasswordHash {
    /// The hash of `password`, which the caller has normalized to NFKC.
    pub fn of(password: &str) -> Self {
        let mut hash = Zeroizing::new([0; SHA1_OUTPUT_LEN]);
        hash.copy_from_slice(digest(&SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes()).as_ref());
        Self(hash)
    }

    /// The entry the list holds when the password is a breached one: the
    /// first bytes of the hash.
    pub fn entry(&self) -> &[u8; BREACHED_PASSWORD_ENTRY_BYTES] {
        self.0
            .first_chunk()
            .expect("an entry is no longer than a hash, asserted above")
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::tests::hex;

    /// The one-block and two-block messages of FIPS 180 and the empty one.
    #[test]
    fn the_hash_is_sha1() {
        for (message, expected) in [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ] {
            let hash = BreachedPasswordHash::of(message);
            assert_eq!(hex(&*hash.0), expected, "{message:?}");
            assert_eq!(
                hex(hash.entry()),
                expected[..2 * BREACHED_PASSWORD_ENTRY_BYTES],
                "{message:?}"
            );
        }
    }

    /// The script that makes the list and this crate cut the same hash the
    /// same way.
    #[test]
    fn the_fixture_list_holds_the_entries_of_its_listed_passwords_only() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/password-list");
        let list = fs::read(fixture.join("list.bin")).expect("the list");
        let corpus = fs::read_to_string(fixture.join("corpus.txt")).expect("the corpus");
        let (entries, rest) = list.as_chunks::<BREACHED_PASSWORD_ENTRY_BYTES>();
        assert!(rest.is_empty());
        let mut listed = 0;
        for line in corpus.lines().filter(|line| !line.starts_with('#')) {
            let [verdict, _count, password] = line
                .splitn(3, '\t')
                .collect::<Vec<_>>()
                .try_into()
                .expect("three columns");
            let expected = match verdict {
                "listed" => true,
                "absent" => false,
                other => panic!("unknown verdict {other}"),
            };
            let hash = BreachedPasswordHash::of(password);
            assert_eq!(
                entries.binary_search(hash.entry()).is_ok(),
                expected,
                "{password}"
            );
            listed += usize::from(expected);
        }
        assert_eq!(listed, entries.len());
    }
}
