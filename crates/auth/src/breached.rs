//! The list of breached passwords (FR-17).

use std::fmt;

use tabellarius_crypto::BreachedPasswordHash;
use tabellarius_types::limits::{
    BREACHED_PASSWORD_ENTRY_BYTES, BREACHED_PASSWORD_LIST_MAX_BYTES, BREACHED_PASSWORDS_MAX,
};

/// Bytes that start at a multiple of 8, so that no entry crosses a page.
#[repr(C, align(8))]
struct Aligned<const BYTES: usize>([u8; BYTES]);

/// The file `scripts/vendor_password_list.py` writes. `THIRD_PARTY.md` has its
/// source and its digest.
static VENDORED: Aligned<{ include_bytes!("../data/breached-passwords.bin").len() }> =
    Aligned(*include_bytes!("../data/breached-passwords.bin"));

/// Breached passwords, each as the first bytes of its SHA-1, in strictly
/// ascending order. The list is read where it is: neither it nor a lookup
/// takes memory of its own.
///
/// ```
/// use tabellarius_auth::BreachedPasswords;
///
/// static LIST: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0];
/// assert!(BreachedPasswords::from_bytes(&LIST).is_ok());
/// assert!(BreachedPasswords::from_bytes(&LIST[1..]).is_err());
/// ```
#[derive(Clone, Copy)]
pub struct BreachedPasswords<'a> {
    entries: &'a [[u8; BREACHED_PASSWORD_ENTRY_BYTES]],
}

/// Why bytes are not a [`BreachedPasswords`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidBreachedPasswords {
    /// They are not whole entries, or there is none.
    #[error("the list is not made of entries of {BREACHED_PASSWORD_ENTRY_BYTES} bytes")]
    Entries,
    /// There are more entries than the server embeds.
    #[error("the list has more than {BREACHED_PASSWORDS_MAX} entries")]
    TooMany,
    /// A lookup would miss some.
    #[error("the entries of the list are not in strictly ascending order")]
    Order,
}

impl BreachedPasswords<'static> {
    /// The list every build embeds. Its size is checked when it is compiled;
    /// a test checks its order, which would take the compiler too long.
    pub const EMBEDDED: Self = {
        let (entries, rest) = VENDORED.0.as_chunks();
        assert!(
            !entries.is_empty() && rest.is_empty(),
            "the vendored list is not made of whole entries"
        );
        assert!(
            VENDORED.0.len() <= BREACHED_PASSWORD_LIST_MAX_BYTES,
            "the vendored list is over its bound"
        );
        Self { entries }
    };
}

impl<'a> BreachedPasswords<'a> {
    /// The list `bytes` holds, all of which are read once to check them.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, InvalidBreachedPasswords> {
        let (entries, rest) = bytes.as_chunks();
        if entries.is_empty() || !rest.is_empty() {
            return Err(InvalidBreachedPasswords::Entries);
        }
        if entries.len() > BREACHED_PASSWORDS_MAX {
            return Err(InvalidBreachedPasswords::TooMany);
        }
        if !entries.is_sorted_by(|first, second| first < second) {
            return Err(InvalidBreachedPasswords::Order);
        }
        Ok(Self { entries })
    }

    /// Whether the password of `hash` is listed.
    pub(crate) fn contains(self, hash: &BreachedPasswordHash) -> bool {
        self.entries.binary_search(hash.entry()).is_ok()
    }
}

impl fmt::Debug for BreachedPasswords<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "BreachedPasswords({})", self.entries.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: impl IntoIterator<Item = u64>) -> Vec<u8> {
        entries.into_iter().flat_map(u64::to_be_bytes).collect()
    }

    #[test]
    fn a_list_a_lookup_could_miss_an_entry_of_is_refused() {
        let most = BREACHED_PASSWORDS_MAX as u64;
        let good = list([1, 256, u64::MAX]);
        for (bytes, expected) in [
            (&good[..], Ok(3)),
            (&list(0..most), Ok(BREACHED_PASSWORDS_MAX)),
            (&[], Err(InvalidBreachedPasswords::Entries)),
            (&good[1..], Err(InvalidBreachedPasswords::Entries)),
            (&list(0..=most), Err(InvalidBreachedPasswords::TooMany)),
            (&list([2, 1]), Err(InvalidBreachedPasswords::Order)),
            (&list([1, 1]), Err(InvalidBreachedPasswords::Order)),
        ] {
            let read = BreachedPasswords::from_bytes(bytes).map(|list| list.entries.len());
            assert_eq!(read, expected);
        }
    }

    #[test]
    fn the_embedded_list_is_full_and_in_order() {
        let read = BreachedPasswords::from_bytes(&VENDORED.0).map(|list| list.entries.len());
        assert_eq!(read, Ok(BREACHED_PASSWORDS_MAX));
        assert_eq!(
            BreachedPasswords::EMBEDDED.entries.as_flattened(),
            VENDORED.0
        );
    }

    #[test]
    fn a_common_password_is_in_the_embedded_list_and_its_neighbour_is_not() {
        for (password, listed) in [
            ("password", true),
            ("qwertyuiopasdfghjkl", true),
            ("qwertyuiopasdfghjk1", false),
        ] {
            let hash = BreachedPasswordHash::of(password);
            assert_eq!(BreachedPasswords::EMBEDDED.contains(&hash), listed);
        }
    }
}
