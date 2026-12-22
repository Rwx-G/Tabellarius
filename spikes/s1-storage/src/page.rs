//! Copied unchanged from `spikes/s2-pages/src/page.rs` (story 1.4); only this
//! header was added.
//!
//! The page cipher of the Rust VFS prototype: AES-256-GCM-SIV through
//! aws-lc-rs, one random 96-bit nonce per seal, the nonce, tag, format and
//! key generation kept in the reserved bytes at the end of every page, in
//! the order of the `*_AT` constants below (the tag first, so ciphertext
//! and tag are contiguous).
//!
//! Associated data binds the format, the key generation, the file role
//! (main database, WAL, rollback journal) and the page's byte offset in that
//! file, so a sealed page cannot be moved to another slot or file.

use std::collections::BTreeMap;

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{hkdf, hmac, rand};

pub const PAGE_SIZE: usize = 4096;
pub const RESERVE: usize = 32;
pub const PAYLOAD: usize = PAGE_SIZE - RESERVE;
const TAG_AT: usize = PAYLOAD;
const NONCE_AT: usize = PAYLOAD + 16;
pub const FORMAT_AT: usize = PAYLOAD + 28;
const GENERATION_AT: usize = PAYLOAD + 29;
pub const NONCE_LEN: usize = 12;
pub const FORMAT_V1: u8 = 0x01;
pub const MAX_GENERATION: u32 = (1 << 24) - 1;
/// WAL frame header: page number, commit size, salt-1, salt-2, checksum-1,
/// checksum-2, each a big-endian u32.
pub const WAL_FRAME_HEADER: usize = 24;

/// Byte range of a page's nonce, for the nonce-reuse scan of the suite.
pub const NONCE_RANGE: std::ops::Range<usize> = NONCE_AT..NONCE_AT + NONCE_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Main = 0,
    Wal = 1,
    Journal = 2,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PageError {
    UnknownFormat(u8),
    UnknownGeneration(u32),
    Authentication,
    Random,
}

/// Random nonces drawn in batches: one aws-lc-rs draw costs about as much
/// as sealing a page (`nonce_draw_12_bytes` in the bench results), so a
/// file draws the nonces of its next writes at once. Each nonce is handed
/// out once and wiped from the pool when taken.
pub struct NoncePool {
    bytes: Box<[u8]>,
    next: usize,
}

pub const POOL_NONCES: usize = 256;

impl NoncePool {
    pub fn new() -> Self {
        Self {
            bytes: vec![0u8; POOL_NONCES * NONCE_LEN].into_boxed_slice(),
            next: POOL_NONCES * NONCE_LEN,
        }
    }

    pub fn take(&mut self) -> Result<[u8; NONCE_LEN], PageError> {
        if self.next == self.bytes.len() {
            rand::fill(&mut self.bytes).map_err(|_| PageError::Random)?;
            self.next = 0;
        }
        let slot = &mut self.bytes[self.next..self.next + NONCE_LEN];
        let nonce: [u8; NONCE_LEN] = slot.try_into().expect("twelve bytes");
        slot.fill(0);
        self.next += NONCE_LEN;
        Ok(nonce)
    }
}

/// One database's page keys, one per live key generation, and the key that
/// masks the WAL frame checksums.
pub struct PageCipher {
    keys: BTreeMap<u32, LessSafeKey>,
    current: u32,
    frame_mask: hmac::Key,
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive(dek: &[u8; 32], info: &[&[u8]], out: &mut [u8]) {
    hkdf::Salt::new(hkdf::HKDF_SHA256, b"tabellarius s2 page keys")
        .extract(dek)
        .expand(info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF-SHA-256 output of 32 bytes is within its limit");
}

impl PageCipher {
    /// Derives the page key of `database` for DEK `generation`. Production
    /// derives one page key per database (global, queue, each account), so
    /// pages cannot move between databases sealed under the same DEK.
    pub fn new(dek: &[u8; 32], database: &str, generation: u32) -> Self {
        let (key, frame_mask) = Self::derive_generation(dek, database, generation);
        Self {
            keys: BTreeMap::from([(generation, key)]),
            current: generation,
            frame_mask,
        }
    }

    /// The page key and the WAL frame mask key of one DEK generation.
    fn derive_generation(
        dek: &[u8; 32],
        database: &str,
        generation: u32,
    ) -> (LessSafeKey, hmac::Key) {
        assert!(generation <= MAX_GENERATION, "page generations are 24-bit");
        let generation_bytes = generation.to_be_bytes();
        let mut bytes = [0u8; 32];
        derive(
            dek,
            &[b"page-v1", database.as_bytes(), &generation_bytes],
            &mut bytes,
        );
        let key = UnboundKey::new(&AES_256_GCM_SIV, &bytes).expect("32-byte AES-256 key");
        derive(
            dek,
            &[b"wal-frame-mask-v1", database.as_bytes(), &generation_bytes],
            &mut bytes,
        );
        let frame_mask = hmac::Key::new(hmac::HMAC_SHA256, &bytes);
        bytes.fill(0);
        (LessSafeKey::new(key), frame_mask)
    }

    /// Adds a live generation and makes it the one new pages are sealed
    /// with. The WAL frame mask key follows the current generation, so the
    /// caller checkpoints and resets the WAL before switching (VERDICT.md).
    /// The spike exercises rotation in unit tests only.
    #[cfg(test)]
    pub fn add_generation(&mut self, dek: &[u8; 32], database: &str, generation: u32) {
        let (key, frame_mask) = Self::derive_generation(dek, database, generation);
        self.keys.insert(generation, key);
        self.current = generation;
        self.frame_mask = frame_mask;
    }

    #[cfg(test)]
    pub fn remove_generation(&mut self, generation: u32) {
        self.keys.remove(&generation);
    }

    fn aad(format: u8, generation: [u8; 3], role: Role, offset: u64) -> [u8; 13] {
        let mut aad = [0u8; 13];
        aad[0] = format;
        aad[1..4].copy_from_slice(&generation);
        aad[4] = role as u8;
        aad[5..13].copy_from_slice(&offset.to_be_bytes());
        aad
    }

    /// Seals `page` in place: the payload becomes ciphertext and the
    /// reserved bytes receive tag, nonce, format and generation.
    pub fn seal(
        &self,
        page: &mut [u8],
        role: Role,
        offset: u64,
        nonces: &mut NoncePool,
    ) -> Result<(), PageError> {
        debug_assert_eq!(page.len(), PAGE_SIZE);
        let key = &self.keys[&self.current];
        let nonce = nonces.take()?;
        let generation: [u8; 3] = self.current.to_be_bytes()[1..4]
            .try_into()
            .expect("three bytes");
        let aad = Self::aad(FORMAT_V1, generation, role, offset);
        let (payload, reserved) = page.split_at_mut(PAYLOAD);
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                payload,
            )
            .map_err(|_| PageError::Authentication)?;
        reserved[..16].copy_from_slice(tag.as_ref());
        reserved[16..28].copy_from_slice(&nonce);
        reserved[28] = FORMAT_V1;
        reserved[29..32].copy_from_slice(&generation);
        Ok(())
    }

    /// Opens `page` in place. On success the payload is plaintext and the
    /// reserved bytes are zero, which is what SQLite wrote there: its WAL
    /// frame and journal checksums cover the whole page, so a read must
    /// return the bytes SQLite checksummed.
    pub fn open(&self, page: &mut [u8], role: Role, offset: u64) -> Result<(), PageError> {
        debug_assert_eq!(page.len(), PAGE_SIZE);
        let format = page[FORMAT_AT];
        if format != FORMAT_V1 {
            return Err(PageError::UnknownFormat(format));
        }
        let generation: [u8; 3] = page[GENERATION_AT..PAGE_SIZE]
            .try_into()
            .expect("three bytes");
        let generation_id = u32::from_be_bytes([0, generation[0], generation[1], generation[2]]);
        let key = self
            .keys
            .get(&generation_id)
            .ok_or(PageError::UnknownGeneration(generation_id))?;
        let nonce: [u8; NONCE_LEN] = page[NONCE_AT..NONCE_AT + NONCE_LEN]
            .try_into()
            .expect("twelve bytes");
        let tag: [u8; 16] = page[TAG_AT..TAG_AT + 16].try_into().expect("sixteen bytes");
        let aad = Self::aad(format, generation, role, offset);
        let (payload, reserved) = page.split_at_mut(PAYLOAD);
        key.open_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &tag,
            payload,
        )
        .map_err(|_| PageError::Authentication)?;
        reserved.fill(0);
        Ok(())
    }

    /// Masks (or unmasks: the operation is its own inverse) the two
    /// checksum words of a WAL frame header. SQLite computes them over the
    /// plaintext page, so stored in clear they would let a reader of the
    /// file confirm a guess of a page's content.
    pub fn mask_frame_header(&self, header: &mut [u8], offset: u64) {
        debug_assert_eq!(header.len(), WAL_FRAME_HEADER);
        let mut context = hmac::Context::with_key(&self.frame_mask);
        context.update(&offset.to_be_bytes());
        context.update(&header[..16]);
        let mask = context.sign();
        for (byte, mask_byte) in header[16..24].iter_mut().zip(mask.as_ref()) {
            *byte ^= mask_byte;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEK: [u8; 32] = [7; 32];

    #[test]
    fn the_pool_hands_out_distinct_nonces_across_refills() {
        let mut pool = NoncePool::new();
        let nonces: std::collections::HashSet<_> =
            (0..POOL_NONCES * 3).map(|_| pool.take().unwrap()).collect();
        assert_eq!(nonces.len(), POOL_NONCES * 3);
    }

    fn sample_page() -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        for (index, byte) in page[..PAYLOAD].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        page
    }

    #[test]
    fn seal_then_open_restores_payload_and_zeroes_reserved_bytes() {
        let cipher = PageCipher::new(&DEK, "account-1", 1);
        let plain = sample_page();
        let mut page = plain.clone();
        cipher
            .seal(&mut page, Role::Main, 8192, &mut NoncePool::new())
            .unwrap();
        assert_ne!(page[..PAYLOAD], plain[..PAYLOAD]);
        assert_eq!(page[FORMAT_AT], FORMAT_V1);
        cipher.open(&mut page, Role::Main, 8192).unwrap();
        assert_eq!(page, plain);
    }

    #[test]
    fn every_bit_of_a_sealed_page_is_authenticated() {
        let cipher = PageCipher::new(&DEK, "account-1", 1);
        let mut sealed = sample_page();
        cipher
            .seal(&mut sealed, Role::Wal, 56, &mut NoncePool::new())
            .unwrap();
        for byte in (0..PAGE_SIZE).step_by(7).chain(PAYLOAD..PAGE_SIZE) {
            let mut page = sealed.clone();
            page[byte] ^= 1 << (byte % 8);
            assert!(
                cipher.open(&mut page, Role::Wal, 56).is_err(),
                "byte {byte}"
            );
        }
    }

    #[test]
    fn a_page_does_not_open_in_another_slot_role_or_database() {
        let cipher = PageCipher::new(&DEK, "account-1", 1);
        let other_database = PageCipher::new(&DEK, "account-2", 1);
        let mut sealed = sample_page();
        cipher
            .seal(&mut sealed, Role::Main, 4096, &mut NoncePool::new())
            .unwrap();
        assert!(cipher.open(&mut sealed.clone(), Role::Main, 8192).is_err());
        assert!(
            cipher
                .open(&mut sealed.clone(), Role::Journal, 4096)
                .is_err()
        );
        assert!(
            other_database
                .open(&mut sealed.clone(), Role::Main, 4096)
                .is_err()
        );
        assert!(cipher.open(&mut sealed, Role::Main, 4096).is_ok());
    }

    #[test]
    fn older_generations_open_until_removed() {
        let mut cipher = PageCipher::new(&DEK, "account-1", 1);
        let mut old = sample_page();
        cipher
            .seal(&mut old, Role::Main, 0, &mut NoncePool::new())
            .unwrap();
        cipher.add_generation(&[9; 32], "account-1", 2);
        let mut new = sample_page();
        cipher
            .seal(&mut new, Role::Main, 0, &mut NoncePool::new())
            .unwrap();
        assert_eq!(new[GENERATION_AT..], [0, 0, 2]);
        assert!(cipher.open(&mut old.clone(), Role::Main, 0).is_ok());
        cipher.remove_generation(1);
        assert_eq!(
            cipher.open(&mut old, Role::Main, 0),
            Err(PageError::UnknownGeneration(1))
        );
        assert!(cipher.open(&mut new, Role::Main, 0).is_ok());
    }

    #[test]
    fn two_seals_of_one_page_use_different_nonces() {
        let cipher = PageCipher::new(&DEK, "account-1", 1);
        let mut first = sample_page();
        let mut second = sample_page();
        cipher
            .seal(&mut first, Role::Main, 0, &mut NoncePool::new())
            .unwrap();
        cipher
            .seal(&mut second, Role::Main, 0, &mut NoncePool::new())
            .unwrap();
        assert_ne!(first[NONCE_RANGE], second[NONCE_RANGE]);
        assert_ne!(first[..PAYLOAD], second[..PAYLOAD]);
    }

    #[test]
    fn frame_header_mask_is_an_involution_bound_to_slot_and_fields() {
        let cipher = PageCipher::new(&DEK, "account-1", 1);
        let header: Vec<u8> = (0..24).collect();
        let mut masked = header.clone();
        cipher.mask_frame_header(&mut masked, 32);
        assert_eq!(masked[..16], header[..16]);
        assert_ne!(masked[16..], header[16..]);
        let mut elsewhere = header.clone();
        cipher.mask_frame_header(&mut elsewhere, 32 + 4120);
        assert_ne!(elsewhere, masked);
        cipher.mask_frame_header(&mut masked, 32);
        assert_eq!(masked, header);
    }
}
