//! The key scheme both engines share. Each account has a DEK (here derived
//! from a spike test key, standing in for a KEK-wrapped DEK); every working
//! key is HKDF-SHA-256 of that DEK with a label, the file it protects and
//! the DEK generation, as the S2 page key is:
//!
//! - SQLite pages: `PageCipher` of S2, `info = "page-v1" || "account.db" || generation`;
//! - redb blocks: `info = "redb-block-v1" || "account.redb" || generation`;
//! - tantivy files: `info = "tantivy-file-v1" || "index" || generation`;
//! - message blobs (import only): AES-256-GCM, `"blob-v1"`, and the blob-id
//!   HMAC key `"blob-id-v1"`.
//!
//! [`ChunkCipher`] seals a unit of up to [`CHUNK`] bytes with AES-256-GCM-SIV
//! and a fresh random nonce, and keeps tag, nonce, format and generation in
//! a 32-byte trailer laid out like the S2 page's reserved bytes. Its
//! associated data is the format, the generation and a caller context that
//! binds the unit to its place (block number, file name, chunk index, final
//! flag), so a unit cannot move.

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf;

use crate::page::{NONCE_LEN, NoncePool};

/// Plaintext bytes per sealed unit (a redb block, a tantivy file chunk).
pub const CHUNK: usize = 4096;
/// Tag (16), nonce (12), format (1), generation (3).
pub const TRAILER: usize = 32;
pub const SEALED_CHUNK: usize = CHUNK + TRAILER;
const FORMAT_V1: u8 = 0x01;

/// The spike's test master key: never used for anything else.
const SPIKE_MASTER: [u8; 32] = [0x53; 32];

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf(secret: &[u8], salt: &[u8], info: &[&[u8]], out: &mut [u8]) {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(secret)
        .expand(info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF-SHA-256 output of 32 bytes is within its limit");
}

/// The DEK of `account`, generation 1.
pub fn account_dek(account: u32) -> [u8; 32] {
    let mut dek = [0u8; 32];
    hkdf(
        &SPIKE_MASTER,
        b"tabellarius s1 spike deks",
        &[b"account-dek-v1", &account.to_be_bytes()],
        &mut dek,
    );
    dek
}

/// A working key from a DEK, with the S2 page key's salt and info layout.
pub fn working_key(dek: &[u8; 32], label: &str, database: &str, generation: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    hkdf(
        dek,
        b"tabellarius s2 page keys",
        &[
            label.as_bytes(),
            database.as_bytes(),
            &generation.to_be_bytes(),
        ],
        &mut key,
    );
    key
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChunkError {
    UnknownFormat(u8),
    UnknownGeneration(u32),
    Authentication,
    Random,
}

/// AES-256-GCM-SIV over units of at most [`CHUNK`] bytes, one key generation.
pub struct ChunkCipher {
    key: LessSafeKey,
    generation: u32,
}

impl std::fmt::Debug for ChunkCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChunkCipher(generation {})", self.generation)
    }
}

impl ChunkCipher {
    /// Panics on a generation of 2^24 or more: the trailer holds 24 bits,
    /// so a larger one would be sealed truncated.
    pub fn new(dek: &[u8; 32], label: &str, database: &str, generation: u32) -> Self {
        assert!(
            generation < 1 << 24,
            "key generation {generation} does not fit the 24-bit trailer field"
        );
        let mut bytes = working_key(dek, label, database, generation);
        let key = UnboundKey::new(&AES_256_GCM_SIV, &bytes).expect("32-byte AES-256 key");
        bytes.fill(0);
        Self {
            key: LessSafeKey::new(key),
            generation,
        }
    }

    fn aad(&self, format: u8, generation: [u8; 3], context: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(4 + context.len());
        aad.push(format);
        aad.extend_from_slice(&generation);
        aad.extend_from_slice(context);
        aad
    }

    /// Seals `unit` in place: `unit` is the plaintext followed by
    /// [`TRAILER`] bytes, which receive tag, nonce, format and generation.
    pub fn seal(
        &self,
        unit: &mut [u8],
        context: &[u8],
        nonces: &mut NoncePool,
    ) -> Result<(), ChunkError> {
        let payload_len = unit.len() - TRAILER;
        let nonce = nonces.take().map_err(|_| ChunkError::Random)?;
        let generation: [u8; 3] = self.generation.to_be_bytes()[1..4]
            .try_into()
            .expect("three bytes");
        let aad = self.aad(FORMAT_V1, generation, context);
        let (payload, trailer) = unit.split_at_mut(payload_len);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad[..]),
                payload,
            )
            .map_err(|_| ChunkError::Authentication)?;
        trailer[..16].copy_from_slice(tag.as_ref());
        trailer[16..28].copy_from_slice(&nonce);
        trailer[28] = FORMAT_V1;
        trailer[29..32].copy_from_slice(&generation);
        Ok(())
    }

    /// Opens `unit` (ciphertext then trailer) in place; on success the
    /// first `unit.len() - TRAILER` bytes are plaintext.
    pub fn open(&self, unit: &mut [u8], context: &[u8]) -> Result<(), ChunkError> {
        let payload_len = unit.len() - TRAILER;
        let (payload, trailer) = unit.split_at_mut(payload_len);
        if trailer[28] != FORMAT_V1 {
            return Err(ChunkError::UnknownFormat(trailer[28]));
        }
        let generation: [u8; 3] = trailer[29..32].try_into().expect("three bytes");
        let generation_id = u32::from_be_bytes([0, generation[0], generation[1], generation[2]]);
        if generation_id != self.generation {
            return Err(ChunkError::UnknownGeneration(generation_id));
        }
        let nonce: [u8; NONCE_LEN] = trailer[16..28].try_into().expect("twelve bytes");
        let tag: [u8; 16] = trailer[..16].try_into().expect("sixteen bytes");
        let aad = self.aad(trailer[28], generation, context);
        self.key
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad[..]),
                &tag,
                payload,
            )
            .map_err(|_| ChunkError::Authentication)?;
        Ok(())
    }
}

/// Whether a trailer was never written (a block the file grew over).
pub fn never_written(trailer: &[u8]) -> bool {
    trailer.iter().all(|&byte| byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "does not fit the 24-bit trailer field")]
    fn a_generation_past_24_bits_is_refused() {
        ChunkCipher::new(&[7; 32], "label", "database", 1 << 24);
    }

    #[test]
    fn a_sealed_unit_opens_only_in_its_context() {
        let cipher = ChunkCipher::new(&account_dek(1), "redb-block-v1", "account.redb", 1);
        let mut unit = vec![7u8; 100 + TRAILER];
        cipher
            .seal(&mut unit, b"block 3", &mut NoncePool::new())
            .unwrap();
        assert_ne!(unit[..100], [7u8; 100]);
        assert_eq!(
            cipher.open(&mut unit.clone(), b"block 4"),
            Err(ChunkError::Authentication)
        );
        let other = ChunkCipher::new(&account_dek(2), "redb-block-v1", "account.redb", 1);
        assert_eq!(
            other.open(&mut unit.clone(), b"block 3"),
            Err(ChunkError::Authentication)
        );
        cipher.open(&mut unit, b"block 3").unwrap();
        assert_eq!(unit[..100], [7u8; 100]);
    }

    #[test]
    fn every_trailer_and_payload_bit_is_authenticated() {
        let cipher = ChunkCipher::new(&account_dek(1), "tantivy-file-v1", "index", 1);
        let mut sealed = vec![1u8; CHUNK + TRAILER];
        cipher
            .seal(&mut sealed, b"ctx", &mut NoncePool::new())
            .unwrap();
        for byte in (0..sealed.len()).step_by(97).chain(CHUNK..CHUNK + TRAILER) {
            let mut unit = sealed.clone();
            unit[byte] ^= 1 << (byte % 8);
            assert!(cipher.open(&mut unit, b"ctx").is_err(), "byte {byte}");
        }
    }
}
