//! The `server.keys` prototype: encoder, decoder and atomic replacement.
//!
//! Byte format, version 1 (integers big-endian):
//!
//! ```text
//! file    = magic version count entry{count}
//! magic   = "TABKEYS\0"
//! version = u8
//! count   = u16
//! entry   = kind kek_generation key_generation algorithm
//!           public_len public nonce sealed_len sealed
//! kind           u8   1 server DEK, 2 server lookup key,
//!                     3 audit checkpoint signing key
//! kek_generation u32  the KEK generation the entry is sealed under
//! key_generation u24  server DEK or signing key generation, the same width
//!                     as the page-key generation of the page format
//!                     (`page::MAX_GENERATION`); 0 for the lookup key,
//!                     which never rotates
//! algorithm      u8   1 AES-256-GCM-SIV
//! public_len     u16, public: the signing key's Ed25519 public key
//!                     (kind 3), else empty
//! nonce          12 bytes, random
//! sealed_len     u16, sealed: ciphertext then 16-byte tag; the plaintext
//!                     is a 32-byte key (an Ed25519 seed for kind 3)
//! ```
//!
//! Each entry is sealed under a wrapping key derived from its KEK
//! generation, with associated data = the file header (magic, version,
//! count), the entry's index and its clear fields. Changing the count,
//! dropping, reordering or editing any entry therefore fails
//! authentication. Every key is present once under every KEK generation
//! the file names (a KEK rotation in progress holds two copies). Decoding
//! is all or nothing: any damage returns an error and no key.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{hkdf, rand};

use crate::page::MAX_GENERATION;

pub const MAGIC: &[u8; 8] = b"TABKEYS\0";
pub const VERSION: u8 = 1;
const HEADER: usize = MAGIC.len() + 1 + 2;
const ALGORITHM_AES_256_GCM_SIV: u8 = 1;
const NONCE: usize = 12;
const TAG: usize = 16;
const KEY_BYTES: usize = 32;
const GENERATION_BYTES: usize = 3;
const ED25519_PUBLIC_KEY: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    ServerDek = 1,
    LookupKey = 2,
    AuditSigningKey = 3,
}

impl Kind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Kind::ServerDek),
            2 => Some(Kind::LookupKey),
            3 => Some(Kind::AuditSigningKey),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeysError {
    Truncated,
    BadMagic,
    UnknownVersion(u8),
    TrailingBytes,
    UnknownKind(u8),
    UnknownAlgorithm(u8),
    Malformed(&'static str),
    MissingKek(u32),
    Authentication {
        entry: usize,
    },
    Duplicate {
        entry: usize,
    },
    Inconsistent {
        entry: usize,
    },
    MissingCopy {
        kind: Kind,
        key_generation: u32,
        kek_generation: u32,
    },
    GenerationTooLarge(u32),
    NoServerDek,
    NoLookupKey,
    Random,
}

/// Key bytes, zeroed on drop, without `Debug`.
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: byte is a valid, aligned, exclusive reference; the
            // volatile write keeps the zeroing from being optimized away.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

/// One entry to encode.
pub struct EntrySpec<'a> {
    pub kind: Kind,
    pub kek_generation: u32,
    pub key_generation: u32,
    pub public: &'a [u8],
    pub secret: &'a [u8],
}

/// What a valid file yields, whole.
pub struct KeySet {
    pub server_deks: BTreeMap<u32, Secret>,
    pub lookup_key: Secret,
    /// Signing key generation to (secret key, public key).
    pub audit_signing_keys: BTreeMap<u32, (Secret, Vec<u8>)>,
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn wrapping_key(kek: &[u8; 32]) -> LessSafeKey {
    let mut bytes = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, b"tabellarius kek")
        .extract(kek)
        .expand(&[b"server.keys-v1"], Len(bytes.len()))
        .and_then(|okm| okm.fill(&mut bytes))
        .expect("HKDF-SHA-256 output of 32 bytes is within its limit");
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM_SIV, &bytes).expect("32-byte key"));
    bytes.fill(0);
    key
}

fn entry_aad(header: &[u8], index: usize, clear: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 2 + clear.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&(index as u16).to_be_bytes());
    aad.extend_from_slice(clear);
    aad
}

/// Encodes `entries`, each sealed under its KEK generation from `keks`.
pub fn encode(
    entries: &[EntrySpec<'_>],
    keks: &BTreeMap<u32, [u8; 32]>,
) -> Result<Vec<u8>, KeysError> {
    let count =
        u16::try_from(entries.len()).map_err(|_| KeysError::Malformed("too many entries"))?;
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&count.to_be_bytes());
    let header = out.clone();
    for (index, entry) in entries.iter().enumerate() {
        let kek = keks
            .get(&entry.kek_generation)
            .ok_or(KeysError::MissingKek(entry.kek_generation))?;
        let public_len = u16::try_from(entry.public.len())
            .map_err(|_| KeysError::Malformed("public key too long"))?;
        if entry.key_generation > MAX_GENERATION {
            return Err(KeysError::GenerationTooLarge(entry.key_generation));
        }
        let mut clear = Vec::new();
        clear.push(entry.kind as u8);
        clear.extend_from_slice(&entry.kek_generation.to_be_bytes());
        clear.extend_from_slice(&entry.key_generation.to_be_bytes()[4 - GENERATION_BYTES..]);
        clear.push(ALGORITHM_AES_256_GCM_SIV);
        clear.extend_from_slice(&public_len.to_be_bytes());
        clear.extend_from_slice(entry.public);
        let mut nonce = [0u8; NONCE];
        rand::fill(&mut nonce).map_err(|_| KeysError::Random)?;
        let mut sealed = entry.secret.to_vec();
        let tag = wrapping_key(kek)
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(entry_aad(&header, index, &clear)),
                &mut sealed,
            )
            .map_err(|_| KeysError::Malformed("seal failed"))?;
        sealed.extend_from_slice(tag.as_ref());
        let sealed_len =
            u16::try_from(sealed.len()).map_err(|_| KeysError::Malformed("secret too long"))?;
        out.extend_from_slice(&clear);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed_len.to_be_bytes());
        out.extend_from_slice(&sealed);
        sealed.fill(0);
    }
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], KeysError> {
        let end = self.position.checked_add(len).ok_or(KeysError::Truncated)?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(KeysError::Truncated)?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, KeysError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, KeysError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("two bytes"),
        ))
    }

    fn u24(&mut self) -> Result<u32, KeysError> {
        let bytes = self.take(GENERATION_BYTES)?;
        Ok(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]))
    }

    fn u32(&mut self) -> Result<u32, KeysError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }
}

/// Decodes a whole file with the KEK generations at hand. Every entry must
/// open; any damage, unknown field or missing KEK generation is an error.
pub fn decode(bytes: &[u8], keks: &BTreeMap<u32, [u8; 32]>) -> Result<KeySet, KeysError> {
    let mut reader = Reader { bytes, position: 0 };
    if reader.take(MAGIC.len())? != MAGIC {
        return Err(KeysError::BadMagic);
    }
    let version = reader.u8()?;
    if version != VERSION {
        return Err(KeysError::UnknownVersion(version));
    }
    let count = reader.u16()? as usize;
    let header = &bytes[..HEADER];

    let mut server_deks: BTreeMap<u32, Secret> = BTreeMap::new();
    let mut lookup_key: Option<Secret> = None;
    let mut audit_signing_keys: BTreeMap<u32, (Secret, Vec<u8>)> = BTreeMap::new();
    let mut seen: BTreeMap<(Kind, u32, u32), ()> = BTreeMap::new();

    for index in 0..count {
        let clear_start = reader.position;
        let kind_byte = reader.u8()?;
        let kek_generation = reader.u32()?;
        let key_generation = reader.u24()?;
        let algorithm = reader.u8()?;
        let public_len = reader.u16()? as usize;
        let public = reader.take(public_len)?.to_vec();
        let clear = &bytes[clear_start..reader.position];
        let nonce: [u8; NONCE] = reader.take(NONCE)?.try_into().expect("twelve bytes");
        let sealed_len = reader.u16()? as usize;
        let sealed = reader.take(sealed_len)?;

        let kind = Kind::from_byte(kind_byte).ok_or(KeysError::UnknownKind(kind_byte))?;
        if algorithm != ALGORITHM_AES_256_GCM_SIV {
            return Err(KeysError::UnknownAlgorithm(algorithm));
        }
        if sealed_len < TAG {
            return Err(KeysError::Malformed("sealed value shorter than its tag"));
        }
        let expected_public = if kind == Kind::AuditSigningKey {
            ED25519_PUBLIC_KEY
        } else {
            0
        };
        if public.len() != expected_public {
            return Err(KeysError::Malformed(
                "public key of the wrong length for its kind",
            ));
        }
        if kind == Kind::LookupKey && key_generation != 0 {
            return Err(KeysError::Malformed("lookup key with a generation"));
        }
        let kek = keks
            .get(&kek_generation)
            .ok_or(KeysError::MissingKek(kek_generation))?;
        let mut plain = Secret::new(sealed);
        let opened_len = wrapping_key(kek)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(entry_aad(header, index, clear)),
                &mut plain.0,
            )
            .map_err(|_| KeysError::Authentication { entry: index })?
            .len();
        plain.0.truncate(opened_len);
        if plain.0.len() != KEY_BYTES {
            return Err(KeysError::Malformed("key of the wrong length"));
        }
        if seen
            .insert((kind, kek_generation, key_generation), ())
            .is_some()
        {
            return Err(KeysError::Duplicate { entry: index });
        }
        let inconsistent = KeysError::Inconsistent { entry: index };
        match kind {
            Kind::ServerDek => match server_deks.get(&key_generation) {
                Some(known) if known.0 != plain.0 => return Err(inconsistent),
                Some(_) => {}
                None => {
                    server_deks.insert(key_generation, plain);
                }
            },
            Kind::LookupKey => match &lookup_key {
                Some(known) if known.0 != plain.0 => return Err(inconsistent),
                Some(_) => {}
                None => lookup_key = Some(plain),
            },
            Kind::AuditSigningKey => match audit_signing_keys.get(&key_generation) {
                Some((known, known_public)) if known.0 != plain.0 || *known_public != public => {
                    return Err(inconsistent);
                }
                Some(_) => {}
                None => {
                    audit_signing_keys.insert(key_generation, (plain, public));
                }
            },
        }
    }
    if reader.position != bytes.len() {
        return Err(KeysError::TrailingBytes);
    }
    let kek_generations: BTreeSet<u32> = seen.keys().map(|(_, kek, _)| *kek).collect();
    let keys: BTreeSet<(Kind, u32)> = seen.keys().map(|(kind, _, key)| (*kind, *key)).collect();
    for (kind, key_generation) in keys {
        for &kek_generation in &kek_generations {
            if !seen.contains_key(&(kind, kek_generation, key_generation)) {
                return Err(KeysError::MissingCopy {
                    kind,
                    key_generation,
                    kek_generation,
                });
            }
        }
    }
    if server_deks.is_empty() {
        return Err(KeysError::NoServerDek);
    }
    let lookup_key = lookup_key.ok_or(KeysError::NoLookupKey)?;
    Ok(KeySet {
        server_deks,
        lookup_key,
        audit_signing_keys,
    })
}

/// The directory of `path` (`.` for a bare file name) and the temporary
/// file beside it.
fn temporary_beside(path: &Path) -> std::io::Result<(PathBuf, PathBuf)> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut temporary = name.to_os_string();
    temporary.push(".tmp");
    let temporary = directory.join(temporary);
    Ok((directory, temporary))
}

/// Replaces `path` atomically, as AD-9 requires of `server.keys`: a new
/// temporary file of mode 0600 beside it (a stale one, or a link planted
/// at that name, is unlinked first and never followed: the file is created
/// with `O_CREAT | O_EXCL`), fsync, rename, directory fsync. On any error
/// the temporary file is removed and `path` is left as it was.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let (directory, temporary) = temporary_beside(path)?;
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let written = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::File::open(&directory)?.sync_all()
}

/// A sample file under two KEK generations (a KEK rotation in progress):
/// two server DEK generations, the lookup key and one audit signing key.
pub fn sample() -> (Vec<u8>, BTreeMap<u32, [u8; 32]>) {
    let keks = BTreeMap::from([(1, [0x11; 32]), (2, [0x22; 32])]);
    let public = [0x55; 32];
    let mut entries = Vec::new();
    for kek_generation in [1, 2] {
        entries.push(EntrySpec {
            kind: Kind::ServerDek,
            kek_generation,
            key_generation: 1,
            public: &[],
            secret: &[0xa1; 32],
        });
        entries.push(EntrySpec {
            kind: Kind::ServerDek,
            kek_generation,
            key_generation: 2,
            public: &[],
            secret: &[0xa2; 32],
        });
        entries.push(EntrySpec {
            kind: Kind::LookupKey,
            kek_generation,
            key_generation: 0,
            public: &[],
            secret: &[0xb0; 32],
        });
        entries.push(EntrySpec {
            kind: Kind::AuditSigningKey,
            kek_generation,
            key_generation: 1,
            public: &public,
            secret: &[0xc1; 32],
        });
    }
    let bytes = encode(&entries, &keks).expect("sample encodes");
    (bytes, keks)
}

/// The damage sweep of the matrix on [`sample`]: every truncation, every
/// single-bit flip and three versions other than [`VERSION`], with the
/// number of cases that decoded anyway.
pub struct Sweep {
    pub file_bytes: usize,
    pub truncations: usize,
    pub truncations_accepted: usize,
    pub bit_flips: usize,
    pub bit_flips_accepted: usize,
    pub versions: Vec<(u8, Result<(), KeysError>)>,
    pub errors: BTreeMap<String, usize>,
}

pub fn sweep() -> Sweep {
    let (bytes, keks) = sample();
    let mut result = Sweep {
        file_bytes: bytes.len(),
        truncations: 0,
        truncations_accepted: 0,
        bit_flips: 0,
        bit_flips_accepted: 0,
        versions: Vec::new(),
        errors: BTreeMap::new(),
    };
    let mut record = |outcome: Result<KeySet, KeysError>| match outcome {
        Ok(_) => true,
        Err(error) => {
            let name = format!("{error:?}");
            let name = name.split([' ', '(']).next().unwrap_or("").to_owned();
            *result.errors.entry(name).or_default() += 1;
            false
        }
    };
    let mut truncations = 0;
    let mut truncations_accepted = 0;
    for len in 0..bytes.len() {
        truncations += 1;
        if record(decode(&bytes[..len], &keks)) {
            truncations_accepted += 1;
        }
    }
    let mut bit_flips = 0;
    let mut bit_flips_accepted = 0;
    for bit in 0..bytes.len() * 8 {
        let mut damaged = bytes.clone();
        damaged[bit / 8] ^= 1 << (bit % 8);
        bit_flips += 1;
        if record(decode(&damaged, &keks)) {
            bit_flips_accepted += 1;
        }
    }
    result.truncations = truncations;
    result.truncations_accepted = truncations_accepted;
    result.bit_flips = bit_flips;
    result.bit_flips_accepted = bit_flips_accepted;
    for version in [0u8, 2, 255] {
        let mut changed = bytes.clone();
        changed[MAGIC.len()] = version;
        result
            .versions
            .push((version, decode(&changed, &keks).map(|_| ())));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_round_trips() {
        let (bytes, keks) = sample();
        let set = decode(&bytes, &keks).unwrap();
        assert_eq!(set.server_deks.keys().copied().collect::<Vec<_>>(), [1, 2]);
        assert_eq!(set.server_deks[&2].expose(), [0xa2; 32]);
        assert_eq!(set.lookup_key.expose(), [0xb0; 32]);
        assert_eq!(set.audit_signing_keys[&1].1, [0x55; 32]);
    }

    #[test]
    fn every_truncation_and_every_bit_flip_fails() {
        let sweep = sweep();
        assert_eq!(sweep.truncations, sweep.file_bytes);
        assert_eq!(sweep.truncations_accepted, 0);
        assert_eq!(sweep.bit_flips, sweep.file_bytes * 8);
        assert_eq!(sweep.bit_flips_accepted, 0);
    }

    #[test]
    fn unknown_versions_fail_before_any_entry() {
        for (version, outcome) in sweep().versions {
            assert_eq!(outcome, Err(KeysError::UnknownVersion(version)));
        }
    }

    #[test]
    fn a_missing_or_wrong_kek_fails() {
        let (bytes, keks) = sample();
        let only_first = BTreeMap::from([(1, keks[&1])]);
        assert_eq!(
            decode(&bytes, &only_first).err(),
            Some(KeysError::MissingKek(2))
        );
        let wrong = BTreeMap::from([(1, [0x99; 32]), (2, keks[&2])]);
        assert_eq!(
            decode(&bytes, &wrong).err(),
            Some(KeysError::Authentication { entry: 0 })
        );
    }

    #[test]
    fn dropping_or_reordering_entries_fails_authentication() {
        let keks = BTreeMap::from([(1, [0x11; 32])]);
        let dek = EntrySpec {
            kind: Kind::ServerDek,
            kek_generation: 1,
            key_generation: 1,
            public: &[],
            secret: &[1; 32],
        };
        let lookup = EntrySpec {
            kind: Kind::LookupKey,
            kek_generation: 1,
            key_generation: 0,
            public: &[],
            secret: &[2; 32],
        };
        let bytes = encode(&[dek, lookup], &keks).unwrap();
        assert!(decode(&bytes, &keks).is_ok());
        let first_len = 1 + 4 + GENERATION_BYTES + 1 + 2 + NONCE + 2 + KEY_BYTES + TAG;
        let mut dropped = bytes[..HEADER + first_len].to_vec();
        dropped[HEADER - 1] = 1;
        assert_eq!(
            decode(&dropped, &keks).err(),
            Some(KeysError::Authentication { entry: 0 })
        );
        let mut swapped = bytes[..HEADER].to_vec();
        swapped.extend_from_slice(&bytes[HEADER + first_len..]);
        swapped.extend_from_slice(&bytes[HEADER..HEADER + first_len]);
        assert_eq!(
            decode(&swapped, &keks).err(),
            Some(KeysError::Authentication { entry: 0 })
        );
    }

    fn entry<'a>(
        kind: Kind,
        kek_generation: u32,
        key_generation: u32,
        public: &'a [u8],
        secret: &'a [u8],
    ) -> EntrySpec<'a> {
        EntrySpec {
            kind,
            kek_generation,
            key_generation,
            public,
            secret,
        }
    }

    const PUBLIC: [u8; ED25519_PUBLIC_KEY] = [0x55; ED25519_PUBLIC_KEY];

    /// A valid one-KEK file: server DEK 1, the lookup key, signing key 1.
    fn valid<'a>(kek_generation: u32) -> Vec<EntrySpec<'a>> {
        vec![
            entry(Kind::ServerDek, kek_generation, 1, &[], &[1; KEY_BYTES]),
            entry(Kind::LookupKey, kek_generation, 0, &[], &[2; KEY_BYTES]),
            entry(
                Kind::AuditSigningKey,
                kek_generation,
                1,
                &PUBLIC,
                &[3; KEY_BYTES],
            ),
        ]
    }

    fn decode_entries(entries: &[EntrySpec<'_>]) -> Result<KeySet, KeysError> {
        let keks = BTreeMap::from([(1, [0x11; 32]), (2, [0x22; 32])]);
        decode(&encode(entries, &keks).expect("encodes"), &keks)
    }

    #[test]
    fn the_valid_base_decodes() {
        assert!(decode_entries(&valid(1)).is_ok());
        let mut both = valid(1);
        both.extend(valid(2));
        assert!(decode_entries(&both).is_ok());
    }

    #[test]
    fn a_key_listed_twice_under_one_kek_is_a_duplicate() {
        let mut entries = valid(1);
        entries.push(entry(Kind::ServerDek, 1, 1, &[], &[1; KEY_BYTES]));
        assert_eq!(
            decode_entries(&entries).err(),
            Some(KeysError::Duplicate { entry: 3 })
        );
    }

    #[test]
    fn two_copies_that_differ_are_inconsistent() {
        let mut entries = valid(1);
        entries.extend(valid(2));
        entries[3] = entry(Kind::ServerDek, 2, 1, &[], &[9; KEY_BYTES]);
        assert_eq!(
            decode_entries(&entries).err(),
            Some(KeysError::Inconsistent { entry: 3 })
        );
    }

    #[test]
    fn a_key_missing_its_copy_under_one_kek_fails() {
        let mut entries = valid(1);
        entries.extend(valid(2));
        entries.push(entry(Kind::ServerDek, 1, 2, &[], &[4; KEY_BYTES]));
        assert_eq!(
            decode_entries(&entries).err(),
            Some(KeysError::MissingCopy {
                kind: Kind::ServerDek,
                key_generation: 2,
                kek_generation: 2,
            })
        );
    }

    #[test]
    fn a_file_without_a_server_dek_or_lookup_key_fails() {
        let mut entries = valid(1);
        entries.remove(0);
        assert_eq!(decode_entries(&entries).err(), Some(KeysError::NoServerDek));
        let mut entries = valid(1);
        entries.remove(1);
        assert_eq!(decode_entries(&entries).err(), Some(KeysError::NoLookupKey));
    }

    #[test]
    fn keys_of_the_wrong_length_fail() {
        let wrong = KeysError::Malformed("key of the wrong length");
        for (index, kind, public) in [
            (0, Kind::ServerDek, &[][..]),
            (1, Kind::LookupKey, &[][..]),
            (2, Kind::AuditSigningKey, &PUBLIC[..]),
        ] {
            for length in [0, KEY_BYTES - 1, KEY_BYTES + 1, 64] {
                let secret = vec![7; length];
                let mut entries = valid(1);
                let generation = entries[index].key_generation;
                entries[index] = entry(kind, 1, generation, public, &secret);
                assert_eq!(decode_entries(&entries).err(), Some(wrong.clone()));
            }
        }
    }

    #[test]
    fn a_public_key_on_the_wrong_kind_or_of_the_wrong_length_fails() {
        let wrong = KeysError::Malformed("public key of the wrong length for its kind");
        let mut entries = valid(1);
        entries[0] = entry(Kind::ServerDek, 1, 1, &PUBLIC, &[1; KEY_BYTES]);
        assert_eq!(decode_entries(&entries).err(), Some(wrong.clone()));
        let mut entries = valid(1);
        entries[1] = entry(Kind::LookupKey, 1, 0, &PUBLIC, &[2; KEY_BYTES]);
        assert_eq!(decode_entries(&entries).err(), Some(wrong.clone()));
        for public in [&[][..], &PUBLIC[..16], &[0x55; 33][..]] {
            let mut entries = valid(1);
            entries[2] = entry(Kind::AuditSigningKey, 1, 1, public, &[3; KEY_BYTES]);
            assert_eq!(decode_entries(&entries).err(), Some(wrong.clone()));
        }
    }

    #[test]
    fn generations_wider_than_the_page_format_cannot_be_encoded() {
        let mut entries = valid(1);
        entries[0].key_generation = MAX_GENERATION;
        assert!(decode_entries(&entries).is_ok());
        entries[0].key_generation = MAX_GENERATION + 1;
        let keks = BTreeMap::from([(1, [0x11; 32])]);
        assert_eq!(
            encode(&entries, &keks).err(),
            Some(KeysError::GenerationTooLarge(MAX_GENERATION + 1))
        );
    }

    fn scratch(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("s2-keys-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn write_atomic_replaces_the_file_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let directory = scratch("replace");
        let path = directory.join("server.keys");
        let (bytes, keks) = sample();
        write_atomic(&path, b"old").unwrap();
        write_atomic(&path, &bytes).unwrap();
        assert!(decode(&fs::read(&path).unwrap(), &keks).is_ok());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!temporary_beside(&path).unwrap().1.exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn write_atomic_never_follows_a_link_planted_at_the_temporary_name() {
        let directory = scratch("link");
        let path = directory.join("server.keys");
        let victim = directory.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        let (_, temporary) = temporary_beside(&path).unwrap();
        std::os::unix::fs::symlink(&victim, &temporary).unwrap();
        write_atomic(&path, b"new").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(fs::read(&path).unwrap(), b"new");
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn write_atomic_removes_its_temporary_file_on_error() {
        let directory = scratch("error");
        let path = directory.join("server.keys");
        fs::create_dir_all(path.join("occupied")).unwrap();
        assert!(write_atomic(&path, b"new").is_err());
        assert!(!temporary_beside(&path).unwrap().1.exists());
        assert!(path.join("occupied").is_dir());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_bare_file_name_lives_in_the_current_directory() {
        let (directory, temporary) = temporary_beside(Path::new("server.keys")).unwrap();
        assert_eq!(directory, PathBuf::from("."));
        assert_eq!(temporary, PathBuf::from("./server.keys.tmp"));
        assert!(temporary_beside(Path::new("/")).is_err());
    }
}
