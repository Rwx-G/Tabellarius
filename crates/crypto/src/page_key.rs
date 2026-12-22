//! Page keys: the AES-256-GCM-SIV key of one database and one DEK
//! generation (spike S2), sealing under random nonces drawn in batches and
//! counting its seals against a ceiling.

use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::rand;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::handle::{NONCE_LEN, SealKey, TAG_LEN};
use crate::working::{Dek, SealLabel};

/// How many nonces a [`NoncePool`] draws at once. One draw of 12 bytes
/// costs about as much as sealing a page (spike S2, `page_cipher_micro`),
/// so a pool spreads that cost over this many seals.
pub const NONCE_POOL_BATCH: usize = 256;

/// Random 96-bit nonces drawn from the aws-lc-rs generator in batches of
/// [`NONCE_POOL_BATCH`]. Each nonce is handed out once and its slot is
/// zeroed when taken; a pool is never stored, so a restart draws new
/// nonces. Only [`PageKey::seal`] takes from it: no caller chooses the
/// nonce of a page.
///
/// It cannot be cloned, so two writers never hand out the same batch:
///
/// ```compile_fail
/// fn copy(pool: &tabellarius_crypto::NoncePool) -> tabellarius_crypto::NoncePool {
///     pool.clone()
/// }
/// ```
pub struct NoncePool {
    nonces: Zeroizing<Box<[u8]>>,
    next: usize,
}

impl NoncePool {
    /// An empty pool: the first seal draws the first batch.
    pub fn new() -> Self {
        let len = NONCE_POOL_BATCH * NONCE_LEN;
        Self {
            nonces: Zeroizing::new(vec![0u8; len].into_boxed_slice()),
            next: len,
        }
    }

    fn take(&mut self) -> Result<[u8; NONCE_LEN], CryptoError> {
        if self.next >= self.nonces.len() {
            rand::fill(&mut self.nonces)?;
            self.next = 0;
        }
        let end = self.next + NONCE_LEN;
        // The pool length is a multiple of NONCE_LEN and `next` steps by
        // NONCE_LEN from 0, so the slot is always in bounds.
        let slot = &mut self.nonces[self.next..end];
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(slot);
        slot.fill(0);
        self.next = end;
        Ok(nonce)
    }
}

impl Default for NoncePool {
    fn default() -> Self {
        Self::new()
    }
}

/// The number of seals after which a [`PageKey`] refuses to seal. Random
/// 96-bit nonces under one key collide with probability at most
/// q^2 / 2^97 after q seals, and spike S2 budgets 2^32 seals per page key
/// (2^-33); the ceiling stays below that budget, and the caller starts a
/// new DEK generation before reaching it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SealCeiling(u64);

impl SealCeiling {
    /// The largest ceiling: one seal short of the 2^32 budget.
    pub const MAX: u64 = (1 << 32) - 1;

    /// The default ceiling, 2^32 - 2^24: it leaves 2^24 seals (64 GiB of
    /// page writes) between the ceiling and the budget, so a ceiling
    /// reached under load never brings a database close to the budget.
    pub const DEFAULT: Self = Self((1 << 32) - (1 << 24));

    /// A ceiling of `seals`, refused when it is 0 or above [`Self::MAX`].
    pub const fn new(seals: u64) -> Result<Self, CryptoError> {
        if seals == 0 || seals > Self::MAX {
            return Err(CryptoError::SealCeilingOutOfRange(seals));
        }
        Ok(Self(seals))
    }

    /// The ceiling as a number of seals.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// What sealing one page produced: the nonce and the tag the page format
/// stores beside the ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageSeal {
    /// The nonce drawn from the pool.
    pub nonce: [u8; NONCE_LEN],
    /// The AES-256-GCM-SIV tag.
    pub tag: [u8; TAG_LEN],
}

/// The page key of one database under one DEK generation:
/// [`Dek::seal_key`] with [`SealLabel::PageEncryption`] and the database
/// scope. It seals under nonces from a [`NoncePool`] only, counts its
/// seals and refuses every seal once the count reaches its
/// [`SealCeiling`]. Like every handle it exposes no bytes and cannot be
/// formatted or cloned.
///
/// ```compile_fail
/// fn show(key: &tabellarius_crypto::PageKey) -> String {
///     format!("{key:?}")
/// }
/// ```
///
/// ```compile_fail
/// fn copy(key: &tabellarius_crypto::PageKey) -> tabellarius_crypto::PageKey {
///     key.clone()
/// }
/// ```
pub struct PageKey {
    key: SealKey,
    seals: AtomicU64,
    ceiling: SealCeiling,
}

impl Dek {
    /// The page key of the database named by `scope` under this DEK.
    /// `seals_made` is the count recorded for this key before (0 for a new
    /// generation), so the ceiling holds across restarts when the caller
    /// stores the count of [`PageKey::seals`].
    pub fn page_key(
        &self,
        scope: &[u8],
        ceiling: SealCeiling,
        seals_made: u64,
    ) -> Result<PageKey, CryptoError> {
        Ok(PageKey {
            key: self.seal_key(SealLabel::PageEncryption, scope)?,
            seals: AtomicU64::new(seals_made),
            ceiling,
        })
    }
}

impl PageKey {
    /// Seals `payload` in place under the next nonce of `nonces` and
    /// returns that nonce with the tag. Once [`PageKey::seals`] has reached
    /// the ceiling, every call fails with
    /// [`CryptoError::SealCeilingReached`] and seals nothing. A seal is
    /// counted before it is made, so a failed seal still counts.
    pub fn seal(
        &self,
        nonces: &mut NoncePool,
        associated_data: &[u8],
        payload: &mut [u8],
    ) -> Result<PageSeal, CryptoError> {
        let ceiling = self.ceiling.get();
        self.seals
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |seals| {
                (seals < ceiling).then_some(seals + 1)
            })
            .map_err(|_| CryptoError::SealCeilingReached { ceiling })?;
        let nonce = nonces.take()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(&nonce, associated_data, payload)?;
        Ok(PageSeal { nonce, tag })
    }

    /// Opens `payload` in place. Any other key, nonce, associated data or
    /// tag, or any damaged byte, fails with [`CryptoError::Authentication`]
    /// and leaves `payload` unspecified: the caller must not use it.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        tag: &[u8; TAG_LEN],
        payload: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.key
            .open_in_place_separate_tag(nonce, associated_data, tag, payload)
    }

    /// How many seals this key has made, including the `seals_made` it
    /// started from.
    pub fn seals(&self) -> u64 {
        self.seals.load(Ordering::SeqCst)
    }

    /// The ceiling of this key.
    pub fn ceiling(&self) -> SealCeiling {
        self.ceiling
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{NONCE_LEN, NONCE_POOL_BATCH, NoncePool};

    #[test]
    fn the_pool_hands_out_distinct_nonces_across_refills_and_wipes_each_slot() {
        let mut pool = NoncePool::new();
        let mut seen = BTreeSet::new();
        for taken in 0..NONCE_POOL_BATCH * 3 {
            let nonce = pool.take().expect("nonce");
            let slot_start = pool.next - NONCE_LEN;
            assert_eq!(
                pool.nonces[slot_start..pool.next],
                [0u8; NONCE_LEN],
                "slot of nonce {taken} not wiped"
            );
            assert!(seen.insert(nonce), "nonce {taken} handed out twice");
        }
    }
}
