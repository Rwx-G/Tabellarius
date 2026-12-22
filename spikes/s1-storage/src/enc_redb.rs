//! A redb storage backend that seals every 4 KiB block of the database
//! with [`ChunkCipher`] (AES-256-GCM-SIV, random nonce), so nothing redb
//! writes reaches the disk in clear.
//!
//! Layout: the logical file is cut into 4096-byte blocks (redb pages are
//! 4 KiB multiples, aligned). Block 0, which holds redb's header and its
//! two commit slots, is kept in two physical copies; every other block `k`
//! has one physical slot. Each physical unit is the sealed block followed
//! by the 32-byte trailer; block 0's copies add an 8-byte write counter.
//!
//! ```text
//! [block 0 copy A: 4096 + 32 + 8][block 0 copy B: 4096 + 32 + 8][block 1: 4096 + 32]...
//! ```
//!
//! Why two copies: redb's crash safety rests on the header write being
//! atomic at the sector level (its god byte and slot checksums). A sealed
//! block is all-or-nothing: a torn write of it fails authentication and
//! would lose both commit slots at once. So block 0 writes alternate
//! between the copies: between two syncs every write goes to the copy that
//! does not hold the last synced header, and a read takes the authentic
//! copy with the highest counter. A torn header write therefore falls back
//! to the last synced header, as a torn sector does for redb on a plain
//! file. Other blocks need no copy: redb writes them copy-on-write into
//! pages no durable commit references, so a torn block is never read.
//!
//! A block whose trailer is all zero was never written (the file grew
//! over it) and reads as zeros, as `set_len` requires.
//!
//! Associated data: the block number (and for block 0 the copy and its
//! counter), so a sealed block cannot move.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{BackendError, StorageBackend};

use crate::keys::{CHUNK, ChunkCipher, SEALED_CHUNK, never_written};
use crate::page::NoncePool;

const COUNTER: usize = 8;
const HEADER_COPY: u64 = (SEALED_CHUNK + COUNTER) as u64;
const HEADER_AREA: u64 = 2 * HEADER_COPY;
const BLOCK: u64 = CHUNK as u64;

pub const FILE: &str = "account.redb";

/// Statistics, for the run results.
#[derive(Default, Debug)]
pub struct Counters {
    pub seals: AtomicU64,
    pub opens: AtomicU64,
    pub header_writes: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
struct HeaderState {
    /// Copy holding the newest header, and its counter.
    newest: Option<(usize, u64)>,
    /// Copy that holds the last synced header: never written before the
    /// next sync.
    durable: Option<usize>,
}

#[derive(Debug)]
pub struct EncBackend {
    file: File,
    cipher: ChunkCipher,
    nonces: Mutex<NoncePool>,
    header: Mutex<HeaderState>,
    /// Serializes read-modify-write of partial blocks.
    partial: Mutex<()>,
    pub counters: Counters,
}

impl std::fmt::Debug for NoncePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NoncePool")
    }
}

fn io(error: std::io::Error) -> BackendError {
    BackendError::Io(error)
}

fn corrupt(message: String) -> BackendError {
    BackendError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message,
    ))
}

fn block_offset(block: u64) -> u64 {
    debug_assert!(block > 0);
    HEADER_AREA + (block - 1) * SEALED_CHUNK as u64
}

fn block_context(block: u64) -> [u8; 9] {
    let mut context = [0u8; 9];
    context[0] = b'b';
    context[1..].copy_from_slice(&block.to_be_bytes());
    context
}

fn header_context(copy: usize, counter: u64) -> [u8; 10] {
    let mut context = [0u8; 10];
    context[0] = b'h';
    context[1] = copy as u8;
    context[2..].copy_from_slice(&counter.to_be_bytes());
    context
}

impl EncBackend {
    pub fn open(path: &Path, cipher: ChunkCipher) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        // Whatever an earlier process left in the page cache is made
        // durable before this process picks the copy it will keep.
        file.sync_all()?;
        let backend = Self {
            file,
            cipher,
            nonces: Mutex::new(NoncePool::new()),
            header: Mutex::new(HeaderState {
                newest: None,
                durable: None,
            }),
            partial: Mutex::new(()),
            counters: Counters::default(),
        };
        let newest = backend.read_header_copies().map_err(|error| match error {
            BackendError::Io(io) => io,
            other => std::io::Error::other(format!("{other}")),
        })?;
        *backend.header.lock().unwrap() = HeaderState {
            newest: newest.as_ref().map(|(copy, counter, _)| (*copy, *counter)),
            durable: newest.as_ref().map(|(copy, _, _)| *copy),
        };
        Ok(backend)
    }

    fn physical_len(&self) -> Result<u64, BackendError> {
        Ok(self.file.metadata().map_err(io)?.len())
    }

    /// The authentic header copy with the highest counter: (copy,
    /// counter, plaintext). `None` when neither copy was ever written.
    fn read_header_copies(&self) -> Result<Option<(usize, u64, Vec<u8>)>, BackendError> {
        if self.physical_len()? < HEADER_AREA {
            return Ok(None);
        }
        let mut area = vec![0u8; HEADER_AREA as usize];
        self.file.read_exact_at(&mut area, 0).map_err(io)?;
        let mut best: Option<(usize, u64, Vec<u8>)> = None;
        let mut failures = Vec::new();
        for copy in 0..2 {
            let unit = &mut area[copy * HEADER_COPY as usize..(copy + 1) * HEADER_COPY as usize];
            let counter = u64::from_be_bytes(unit[SEALED_CHUNK..].try_into().expect("8"));
            let sealed = &mut unit[..SEALED_CHUNK];
            if never_written(&sealed[CHUNK..]) && counter == 0 {
                if sealed[..CHUNK].iter().any(|&byte| byte != 0) {
                    failures.push(format!("copy {copy}: zero trailer over data"));
                }
                continue;
            }
            self.counters.opens.fetch_add(1, Ordering::Relaxed);
            match self.cipher.open(sealed, &header_context(copy, counter)) {
                Ok(()) => {
                    if best.as_ref().is_none_or(|(_, newest, _)| counter > *newest) {
                        best = Some((copy, counter, sealed[..CHUNK].to_vec()));
                    }
                }
                Err(error) => failures.push(format!("copy {copy}: {error:?}")),
            }
        }
        if best.is_none() && !failures.is_empty() {
            return Err(corrupt(format!(
                "no authentic header copy: {}",
                failures.join(", ")
            )));
        }
        Ok(best)
    }

    fn read_block(&self, block: u64, out: &mut [u8]) -> Result<(), BackendError> {
        if block == 0 {
            match self.read_header_copies()? {
                Some((_, _, plain)) => out.copy_from_slice(&plain),
                None => out.fill(0),
            }
            return Ok(());
        }
        let mut unit = vec![0u8; SEALED_CHUNK];
        self.file
            .read_exact_at(&mut unit, block_offset(block))
            .map_err(io)?;
        self.open_unit(block, &mut unit)?;
        out.copy_from_slice(&unit[..CHUNK]);
        Ok(())
    }

    fn open_unit(&self, block: u64, unit: &mut [u8]) -> Result<(), BackendError> {
        if never_written(&unit[CHUNK..]) {
            // Only space the file grew over reads as zeros: a zero trailer
            // in front of data is damage, not an unwritten block.
            if unit[..CHUNK].iter().any(|&byte| byte != 0) {
                return Err(corrupt(format!("block {block}: zero trailer over data")));
            }
            return Ok(());
        }
        self.counters.opens.fetch_add(1, Ordering::Relaxed);
        self.cipher
            .open(unit, &block_context(block))
            .map_err(|error| corrupt(format!("block {block}: {error:?}")))
    }

    fn seal_unit(&self, block: u64, unit: &mut [u8]) -> Result<(), BackendError> {
        let mut nonces = self.nonces.lock().unwrap();
        self.cipher
            .seal(unit, &block_context(block), &mut nonces)
            .map_err(|error| corrupt(format!("sealing block {block}: {error:?}")))?;
        self.counters.seals.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn write_header(&self, plain: &[u8]) -> Result<(), BackendError> {
        let mut state = self.header.lock().unwrap();
        let copy = match state.durable {
            Some(durable) => 1 - durable,
            None => 0,
        };
        let counter = state.newest.map_or(1, |(_, counter)| counter + 1);
        let mut unit = vec![0u8; HEADER_COPY as usize];
        unit[..CHUNK].copy_from_slice(plain);
        unit[SEALED_CHUNK..].copy_from_slice(&counter.to_be_bytes());
        {
            let mut nonces = self.nonces.lock().unwrap();
            self.cipher
                .seal(
                    &mut unit[..SEALED_CHUNK],
                    &header_context(copy, counter),
                    &mut nonces,
                )
                .map_err(|error| corrupt(format!("sealing header: {error:?}")))?;
        }
        self.file
            .write_all_at(&unit, copy as u64 * HEADER_COPY)
            .map_err(io)?;
        state.newest = Some((copy, counter));
        self.counters.header_writes.fetch_add(1, Ordering::Relaxed);
        self.counters.seals.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Writes one whole block `block` from `plain`.
    fn write_block(&self, block: u64, plain: &[u8]) -> Result<(), BackendError> {
        if block == 0 {
            return self.write_header(plain);
        }
        let mut unit = vec![0u8; SEALED_CHUNK];
        unit[..CHUNK].copy_from_slice(plain);
        self.seal_unit(block, &mut unit)?;
        self.file
            .write_all_at(&unit, block_offset(block))
            .map_err(io)
    }
}

impl StorageBackend for EncBackend {
    fn len(&self) -> Result<u64, BackendError> {
        let physical = self.physical_len()?;
        if physical == 0 {
            return Ok(0);
        }
        if physical < HEADER_AREA {
            return Err(corrupt(format!("file of {physical} bytes")));
        }
        Ok(BLOCK + (physical - HEADER_AREA) / SEALED_CHUNK as u64 * BLOCK)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let end = offset + out.len() as u64;
        if end > self.len()? {
            return Err(corrupt(format!(
                "read past the end: {offset}+{}",
                out.len()
            )));
        }
        let aligned = offset.is_multiple_of(BLOCK) && (out.len() as u64).is_multiple_of(BLOCK);
        if aligned && offset > 0 && !out.is_empty() {
            // The common case: whole pages, one read for all their units.
            let first = offset / BLOCK;
            let count = out.len() / CHUNK;
            let mut units = vec![0u8; count * SEALED_CHUNK];
            self.file
                .read_exact_at(&mut units, block_offset(first))
                .map_err(io)?;
            for (index, unit) in units
                .as_chunks_mut::<SEALED_CHUNK>()
                .0
                .iter_mut()
                .enumerate()
            {
                self.open_unit(first + index as u64, unit)?;
                out[index * CHUNK..(index + 1) * CHUNK].copy_from_slice(&unit[..CHUNK]);
            }
            return Ok(());
        }
        let mut position = offset;
        let mut plain = vec![0u8; CHUNK];
        while position < end {
            let block = position / BLOCK;
            let within = (position % BLOCK) as usize;
            let take = (CHUNK - within).min((end - position) as usize);
            self.read_block(block, &mut plain)?;
            let at = (position - offset) as usize;
            out[at..at + take].copy_from_slice(&plain[within..within + take]);
            position += take as u64;
        }
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        if !len.is_multiple_of(BLOCK) {
            return Err(corrupt(format!("length {len} is not a block multiple")));
        }
        let physical = if len == 0 {
            0
        } else {
            HEADER_AREA + (len / BLOCK - 1) * SEALED_CHUNK as u64
        };
        self.file.set_len(physical).map_err(io)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        let mut state = self.header.lock().unwrap();
        self.file.sync_data().map_err(io)?;
        state.durable = state.newest.map(|(copy, _)| copy);
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let end = offset + data.len() as u64;
        let aligned = offset.is_multiple_of(BLOCK) && (data.len() as u64).is_multiple_of(BLOCK);
        if aligned && offset > 0 && !data.is_empty() {
            let first = offset / BLOCK;
            let mut units = vec![0u8; data.len() / CHUNK * SEALED_CHUNK];
            for (index, unit) in units
                .as_chunks_mut::<SEALED_CHUNK>()
                .0
                .iter_mut()
                .enumerate()
            {
                unit[..CHUNK].copy_from_slice(&data[index * CHUNK..(index + 1) * CHUNK]);
                self.seal_unit(first + index as u64, unit)?;
            }
            return self
                .file
                .write_all_at(&units, block_offset(first))
                .map_err(io);
        }
        let _guard = self.partial.lock().unwrap();
        let mut position = offset;
        let mut plain = vec![0u8; CHUNK];
        while position < end {
            let block = position / BLOCK;
            let within = (position % BLOCK) as usize;
            let take = (CHUNK - within).min((end - position) as usize);
            if take < CHUNK {
                self.read_block(block, &mut plain)?;
            }
            let at = (position - offset) as usize;
            plain[within..within + take].copy_from_slice(&data[at..at + take]);
            self.write_block(block, &plain)?;
            position += take as u64;
        }
        Ok(())
    }
}

/// Whether every byte of a redb file written by [`EncBackend`] lies in a
/// sealed unit that authenticates (or was never written): the structural
/// form of "no plaintext on disk". Returns (units checked, failures).
pub fn sealed_coverage(path: &Path, cipher: &ChunkCipher) -> std::io::Result<(u64, Vec<String>)> {
    let bytes = std::fs::read(path)?;
    let mut failures = Vec::new();
    let mut units = 0;
    if bytes.is_empty() {
        return Ok((0, failures));
    }
    if (bytes.len() as u64) < HEADER_AREA
        || !(bytes.len() as u64 - HEADER_AREA).is_multiple_of(SEALED_CHUNK as u64)
    {
        failures.push(format!("length {} is not a sealed layout", bytes.len()));
        return Ok((0, failures));
    }
    for copy in 0..2 {
        let start = copy * HEADER_COPY as usize;
        let mut unit = bytes[start..start + SEALED_CHUNK].to_vec();
        let counter = u64::from_be_bytes(
            bytes[start + SEALED_CHUNK..start + HEADER_COPY as usize]
                .try_into()
                .expect("8"),
        );
        units += 1;
        if never_written(&unit[CHUNK..]) && counter == 0 {
            if unit[..CHUNK].iter().any(|&byte| byte != 0) {
                failures.push(format!("header copy {copy} unsealed but not empty"));
            }
            continue;
        }
        if cipher
            .open(&mut unit, &header_context(copy, counter))
            .is_err()
        {
            failures.push(format!("header copy {copy}"));
        }
    }
    for (index, chunk) in bytes[HEADER_AREA as usize..]
        .as_chunks::<SEALED_CHUNK>()
        .0
        .iter()
        .enumerate()
    {
        units += 1;
        let mut unit = chunk.to_vec();
        if never_written(&unit[CHUNK..]) {
            if unit[..CHUNK].iter().any(|&byte| byte != 0) {
                failures.push(format!("block {} unsealed but not empty", index + 1));
            }
            continue;
        }
        if cipher
            .open(&mut unit, &block_context(index as u64 + 1))
            .is_err()
        {
            failures.push(format!("block {}", index + 1));
        }
    }
    Ok((units, failures))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> ChunkCipher {
        ChunkCipher::new(&crate::keys::account_dek(9), "redb-block-v1", FILE, 1)
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let directory =
            std::env::temp_dir().join(format!("s1-enc-redb-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn blocks_round_trip_and_grow_as_zeros() {
        let directory = scratch("round-trip");
        let backend = EncBackend::open(&directory.join(FILE), cipher()).unwrap();
        backend.set_len(4 * BLOCK).unwrap();
        assert_eq!(backend.len().unwrap(), 4 * BLOCK);
        let mut out = vec![1u8; 2 * CHUNK];
        backend.read(BLOCK, &mut out).unwrap();
        assert!(out.iter().all(|&byte| byte == 0));
        let data: Vec<u8> = (0..2 * CHUNK).map(|i| (i % 251) as u8).collect();
        backend.write(2 * BLOCK, &data).unwrap();
        backend.write(10, b"header bytes").unwrap();
        let mut back = vec![0u8; 2 * CHUNK];
        backend.read(2 * BLOCK, &mut back).unwrap();
        assert_eq!(back, data);
        let mut header = [0u8; 12];
        backend.read(10, &mut header).unwrap();
        assert_eq!(&header, b"header bytes");
        backend.sync_data().unwrap();
        let (units, failures) = sealed_coverage(&directory.join(FILE), &cipher()).unwrap();
        assert_eq!(units, 5);
        assert!(failures.is_empty(), "{failures:?}");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_zero_trailer_reads_as_zeros_only_over_an_empty_block() {
        let directory = scratch("zero-trailer");
        let path = directory.join(FILE);
        let backend = EncBackend::open(&path, cipher()).unwrap();
        backend.set_len(3 * BLOCK).unwrap();
        let mut out = vec![1u8; CHUNK];
        backend.read(BLOCK, &mut out).unwrap();
        assert!(out.iter().all(|&byte| byte == 0));
        let data = vec![0x5au8; CHUNK];
        backend.write(2 * BLOCK, &data).unwrap();
        // Zero the trailer of the written block, leaving its payload.
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[0u8; SEALED_CHUNK - CHUNK], block_offset(2) + CHUNK as u64)
            .unwrap();
        assert!(backend.read(2 * BLOCK, &mut out).is_err());
        let (_, failures) = sealed_coverage(&path, &cipher()).unwrap();
        assert_eq!(failures, vec!["block 2 unsealed but not empty".to_owned()]);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_torn_header_write_falls_back_to_the_synced_copy() {
        let directory = scratch("torn");
        let path = directory.join(FILE);
        {
            let backend = EncBackend::open(&path, cipher()).unwrap();
            backend.set_len(2 * BLOCK).unwrap();
            backend.write(0, b"synced").unwrap();
            backend.sync_data().unwrap();
            backend.write(0, b"newer!").unwrap();
            backend.write(0, b"newest").unwrap();
        }
        // Tear the copy written after the sync: it must be the other one.
        let mut bytes = std::fs::read(&path).unwrap();
        let state_copy = 1usize;
        bytes[state_copy * HEADER_COPY as usize + 100] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        let backend = EncBackend::open(&path, cipher()).unwrap();
        let mut header = [0u8; 6];
        backend.read(0, &mut header).unwrap();
        assert_eq!(&header, b"synced");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn redb_runs_on_the_encrypted_backend() {
        let directory = scratch("redb");
        let path = directory.join(FILE);
        const TABLE: redb::TableDefinition<u64, &str> = redb::TableDefinition::new("t");
        {
            let backend = EncBackend::open(&path, cipher()).unwrap();
            let db = redb::Builder::new().create_with_backend(backend).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut table = txn.open_table(TABLE).unwrap();
                for key in 0..2_000u64 {
                    table.insert(key, "S1REDBPLAINTEXT").unwrap();
                }
            }
            txn.commit().unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(15).any(|window| window == b"S1REDBPLAINTEXT"));
        let (_, failures) = sealed_coverage(&path, &cipher()).unwrap();
        assert!(failures.is_empty(), "{failures:?}");
        let backend = EncBackend::open(&path, cipher()).unwrap();
        let db = redb::Builder::new().create_with_backend(backend).unwrap();
        let txn = redb::ReadableDatabase::begin_read(&db).unwrap();
        let table = txn.open_table(TABLE).unwrap();
        use redb::ReadableTableMetadata;
        assert_eq!(table.len().unwrap(), 2_000);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
