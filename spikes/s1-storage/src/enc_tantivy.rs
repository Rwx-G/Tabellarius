//! A tantivy `Directory` that seals every file it writes with
//! [`ChunkCipher`] (AES-256-GCM-SIV, random nonce per chunk), so no
//! segment, store, meta or managed file reaches the disk in clear.
//!
//! File layout: the plaintext cut into chunks of [`CHUNK`] bytes, each
//! stored sealed with its 32-byte trailer. The associated data names the
//! file, the chunk index and whether it is the last chunk, so chunks cannot
//! move between files or positions and a file cut at a chunk boundary
//! fails. Every file ends with a final chunk, empty for an empty file.
//!
//! tantivy normally memory-maps its files; it cannot here (the bytes on
//! disk are ciphertext), so every read decrypts the chunks it covers into
//! heap memory. What tantivy keeps for a segment's life (term dictionary,
//! fast fields, field norms) is therefore anonymous memory, not page cache.
//!
//! `plain` mode passes bytes through unchanged: the control of the
//! sentinel stage, the same code path without the cipher.
//!
//! Durability: `terminate` fsyncs the file; `atomic_write` writes a
//! temporary file, fsyncs it, renames it and fsyncs the directory (tantivy's
//! own `MmapDirectory` does not fsync the directory after the rename).

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tantivy::HasLen;
use tantivy::directory::error::{DeleteError, LockError, OpenReadError, OpenWriteError};
use tantivy::directory::{
    AntiCallToken, Directory, DirectoryLock, FileHandle, Lock, OwnedBytes, TerminatingWrite,
    WatchCallback, WatchHandle, WritePtr,
};

use crate::keys::{CHUNK, ChunkCipher, SEALED_CHUNK, TRAILER};
use crate::page::NoncePool;

static TEMPORARY_SERIAL: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct EncDirectory {
    root: Arc<PathBuf>,
    cipher: Option<Arc<ChunkCipher>>,
}

fn context(name: &str, chunk: u64, last: bool) -> Vec<u8> {
    let mut context = Vec::with_capacity(name.len() + 10);
    context.extend_from_slice(&chunk.to_be_bytes());
    context.push(u8::from(last));
    context.extend_from_slice(name.as_bytes());
    context
}

fn name_of(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Plaintext length of a sealed file of `physical` bytes, and its chunk
/// count; `None` if no sealed layout has that length.
fn sealed_len(physical: u64) -> Option<(u64, u64)> {
    if physical == 0 {
        return None;
    }
    let chunks = physical.div_ceil(SEALED_CHUNK as u64);
    let last = physical - (chunks - 1) * SEALED_CHUNK as u64;
    (last >= TRAILER as u64).then(|| (physical - chunks * TRAILER as u64, chunks))
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Seals `plain` as a whole file named `name`.
fn seal_all(cipher: &ChunkCipher, name: &str, plain: &[u8]) -> io::Result<Vec<u8>> {
    let chunks = plain.len().div_ceil(CHUNK).max(1);
    let mut out = Vec::with_capacity(plain.len() + chunks * TRAILER);
    let mut nonces = NoncePool::new();
    for index in 0..chunks {
        let part = &plain[(index * CHUNK).min(plain.len())..((index + 1) * CHUNK).min(plain.len())];
        let start = out.len();
        out.extend_from_slice(part);
        out.resize(start + part.len() + TRAILER, 0);
        cipher
            .seal(
                &mut out[start..],
                &context(name, index as u64, index + 1 == chunks),
                &mut nonces,
            )
            .map_err(|error| invalid(format!("sealing {name}: {error:?}")))?;
    }
    Ok(out)
}

/// Opens a whole sealed file named `name`.
fn open_all(cipher: &ChunkCipher, name: &str, mut sealed: Vec<u8>) -> io::Result<Vec<u8>> {
    let (len, chunks) = sealed_len(sealed.len() as u64)
        .ok_or_else(|| invalid(format!("{name}: no sealed layout")))?;
    for index in 0..chunks as usize {
        let start = index * SEALED_CHUNK;
        let end = (start + SEALED_CHUNK).min(sealed.len());
        cipher
            .open(
                &mut sealed[start..end],
                &context(name, index as u64, index as u64 + 1 == chunks),
            )
            .map_err(|error| invalid(format!("{name} chunk {index}: {error:?}")))?;
    }
    let mut plain = Vec::with_capacity(len as usize);
    for unit in sealed.chunks(SEALED_CHUNK) {
        plain.extend_from_slice(&unit[..unit.len() - TRAILER]);
    }
    Ok(plain)
}

impl EncDirectory {
    pub fn open(root: &Path, cipher: Option<ChunkCipher>) -> io::Result<Self> {
        std::fs::create_dir_all(root)?;
        Ok(Self {
            root: Arc::new(root.to_path_buf()),
            cipher: cipher.map(Arc::new),
        })
    }

    fn resolve(&self, path: &Path) -> PathBuf {
        self.root.join(path)
    }
}

struct EncFile {
    file: File,
    name: String,
    len: usize,
    cipher: Option<Arc<ChunkCipher>>,
}

impl std::fmt::Debug for EncFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncFile({}, {} bytes)", self.name, self.len)
    }
}

impl HasLen for EncFile {
    fn len(&self) -> usize {
        self.len
    }
}

impl FileHandle for EncFile {
    fn read_bytes(&self, range: Range<usize>) -> io::Result<OwnedBytes> {
        if range.is_empty() {
            return Ok(OwnedBytes::empty());
        }
        if range.end > self.len {
            return Err(invalid(format!("{}: read past the end", self.name)));
        }
        let Some(cipher) = &self.cipher else {
            let mut plain = vec![0u8; range.len()];
            self.file.read_exact_at(&mut plain, range.start as u64)?;
            return Ok(OwnedBytes::new(plain));
        };
        let chunks = (self.len.max(1)).div_ceil(CHUNK) as u64;
        let first = (range.start / CHUNK) as u64;
        let last = ((range.end - 1) / CHUNK) as u64;
        let physical_start = first * SEALED_CHUNK as u64;
        let physical_end = if last + 1 == chunks {
            (self.len + chunks as usize * TRAILER) as u64
        } else {
            (last + 1) * SEALED_CHUNK as u64
        };
        let mut sealed = vec![0u8; (physical_end - physical_start) as usize];
        self.file.read_exact_at(&mut sealed, physical_start)?;
        let mut plain = Vec::with_capacity(range.len());
        for (offset, unit) in sealed.chunks_mut(SEALED_CHUNK).enumerate() {
            let index = first + offset as u64;
            cipher
                .open(unit, &context(&self.name, index, index + 1 == chunks))
                .map_err(|error| invalid(format!("{} chunk {index}: {error:?}", self.name)))?;
            let chunk_start = index as usize * CHUNK;
            let payload = &unit[..unit.len() - TRAILER];
            let from = range.start.max(chunk_start) - chunk_start;
            let to = range.end.min(chunk_start + payload.len()) - chunk_start;
            plain.extend_from_slice(&payload[from..to]);
        }
        Ok(OwnedBytes::new(plain))
    }
}

struct EncWriter {
    out: BufWriter<File>,
    name: String,
    cipher: Option<Arc<ChunkCipher>>,
    nonces: NoncePool,
    /// Plaintext not sealed yet: a full chunk is sealed only once more data
    /// follows, so the last chunk can carry the final flag.
    pending: Vec<u8>,
    chunk: u64,
}

impl EncWriter {
    fn seal_pending(&mut self, last: bool) -> io::Result<()> {
        let cipher = self.cipher.as_ref().expect("sealing writer");
        let len = self.pending.len();
        self.pending.resize(len + TRAILER, 0);
        cipher
            .seal(
                &mut self.pending,
                &context(&self.name, self.chunk, last),
                &mut self.nonces,
            )
            .map_err(|error| invalid(format!("sealing {}: {error:?}", self.name)))?;
        self.out.write_all(&self.pending)?;
        self.pending.clear();
        self.chunk += 1;
        Ok(())
    }
}

impl Write for EncWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.cipher.is_none() {
            return self.out.write(data);
        }
        let mut rest = data;
        while !rest.is_empty() {
            if self.pending.len() == CHUNK {
                self.seal_pending(false)?;
            }
            let take = (CHUNK - self.pending.len()).min(rest.len());
            self.pending.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        Ok(data.len())
    }

    /// Writes out sealed chunks only; the pending chunk waits for more data
    /// or for `terminate`.
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl TerminatingWrite for EncWriter {
    fn terminate_ref(&mut self, _: AntiCallToken) -> io::Result<()> {
        if self.cipher.is_some() {
            self.seal_pending(true)?;
        }
        self.out.flush()?;
        self.out.get_ref().sync_data()
    }
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

impl Directory for EncDirectory {
    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        let full = self.resolve(path);
        let file = File::open(&full).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                OpenReadError::FileDoesNotExist(path.to_owned())
            } else {
                OpenReadError::wrap_io_error(error, path.to_owned())
            }
        })?;
        let physical = file
            .metadata()
            .map_err(|error| OpenReadError::wrap_io_error(error, path.to_owned()))?
            .len();
        let len = match &self.cipher {
            None => physical,
            Some(_) => {
                sealed_len(physical)
                    .ok_or_else(|| {
                        OpenReadError::wrap_io_error(
                            invalid(format!("{}: no sealed layout", path.display())),
                            path.to_owned(),
                        )
                    })?
                    .0
            }
        };
        Ok(Arc::new(EncFile {
            file,
            name: name_of(path),
            len: len as usize,
            cipher: self.cipher.clone(),
        }))
    }

    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        std::fs::remove_file(self.resolve(path)).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                DeleteError::FileDoesNotExist(path.to_owned())
            } else {
                DeleteError::IoError {
                    io_error: Arc::new(error),
                    filepath: path.to_owned(),
                }
            }
        })
    }

    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        self.resolve(path)
            .try_exists()
            .map_err(|error| OpenReadError::wrap_io_error(error, path.to_owned()))
    }

    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.resolve(path))
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    OpenWriteError::FileAlreadyExists(path.to_owned())
                } else {
                    OpenWriteError::wrap_io_error(error, path.to_owned())
                }
            })?;
        let writer = EncWriter {
            out: BufWriter::with_capacity(64 * 1024, file),
            name: name_of(path),
            cipher: self.cipher.clone(),
            nonces: NoncePool::new(),
            pending: Vec::with_capacity(SEALED_CHUNK),
            chunk: 0,
        };
        Ok(BufWriter::new(Box::new(writer)))
    }

    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        let bytes = std::fs::read(self.resolve(path)).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                OpenReadError::FileDoesNotExist(path.to_owned())
            } else {
                OpenReadError::wrap_io_error(error, path.to_owned())
            }
        })?;
        match &self.cipher {
            None => Ok(bytes),
            Some(cipher) => open_all(cipher, &name_of(path), bytes)
                .map_err(|error| OpenReadError::wrap_io_error(error, path.to_owned())),
        }
    }

    fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let full = self.resolve(path);
        let bytes = match &self.cipher {
            None => data.to_vec(),
            Some(cipher) => seal_all(cipher, &name_of(path), data)?,
        };
        // tantivy's indexing and merge threads both rewrite .managed.json:
        // each call needs its own temporary file.
        let serial = TEMPORARY_SERIAL.fetch_add(1, Ordering::Relaxed);
        let temporary = self.root.join(format!(
            ".{}.tmp-{}-{serial}",
            name_of(path),
            std::process::id()
        ));
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_data()?;
        }
        std::fs::rename(&temporary, &full)?;
        sync_directory(&self.root)
    }

    fn sync_directory(&self) -> io::Result<()> {
        sync_directory(&self.root)
    }

    fn acquire_lock(&self, lock: &Lock) -> Result<DirectoryLock, LockError> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.resolve(&lock.filepath))
            .map_err(LockError::wrap_io_error)?;
        if lock.is_blocking {
            file.lock().map_err(LockError::wrap_io_error)?;
        } else if file.try_lock().is_err() {
            return Err(LockError::LockBusy);
        }
        Ok(DirectoryLock::from(Box::new(file)))
    }

    fn watch(&self, _: WatchCallback) -> tantivy::Result<WatchHandle> {
        Ok(WatchHandle::empty())
    }
}

/// Whether every file of `root` is entirely made of sealed chunks that
/// authenticate (empty lock files aside): the structural form of "no
/// plaintext on disk". Returns (files checked, chunks checked, failures).
pub fn sealed_coverage(root: &Path, cipher: &ChunkCipher) -> io::Result<(u64, u64, Vec<String>)> {
    let mut files = 0;
    let mut chunks = 0;
    let mut failures = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let bytes = std::fs::read(entry.path())?;
        files += 1;
        if bytes.is_empty() && name.ends_with(".lock") {
            continue;
        }
        let Some((_, count)) = sealed_len(bytes.len() as u64) else {
            failures.push(format!("{name}: no sealed layout"));
            continue;
        };
        chunks += count;
        // A temporary file of an interrupted atomic_write is sealed under
        // the name it was going to take.
        let sealed_as = match name
            .strip_prefix('.')
            .and_then(|rest| rest.rsplit_once(".tmp-"))
        {
            Some((target, _)) => target.to_owned(),
            None => name.clone(),
        };
        if let Err(error) = open_all(cipher, &sealed_as, bytes) {
            failures.push(format!("{name}: {error}"));
        }
    }
    Ok((files, chunks, failures))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> ChunkCipher {
        ChunkCipher::new(&crate::keys::account_dek(5), "tantivy-file-v1", "index", 1)
    }

    #[test]
    fn files_round_trip_at_every_length_around_chunk_boundaries() {
        let root = std::env::temp_dir().join(format!("s1-enc-tantivy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let directory = EncDirectory::open(&root, Some(cipher())).unwrap();
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 7] {
            let path = PathBuf::from(format!("f{len}"));
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let mut writer = directory.open_write(&path).unwrap();
            for piece in data.chunks(1000) {
                writer.write_all(piece).unwrap();
            }
            writer.terminate().unwrap();
            let handle = directory.get_file_handle(&path).unwrap();
            assert_eq!(handle.len(), len);
            assert_eq!(handle.read_bytes(0..len).unwrap().as_slice(), &data[..]);
            if len > 10 {
                let range = len / 3..len - 2;
                assert_eq!(
                    handle.read_bytes(range.clone()).unwrap().as_slice(),
                    &data[range]
                );
            }
        }
        directory
            .atomic_write(Path::new("meta.json"), b"{\"x\":1}")
            .unwrap();
        assert_eq!(
            directory.atomic_read(Path::new("meta.json")).unwrap(),
            b"{\"x\":1}"
        );
        let (_, _, failures) = sealed_coverage(&root, &cipher()).unwrap();
        assert!(failures.is_empty(), "{failures:?}");
        // A file cut at a chunk boundary no longer opens.
        let full = root.join(format!("f{}", 3 * CHUNK + 7));
        let bytes = std::fs::read(&full).unwrap();
        std::fs::write(&full, &bytes[..3 * SEALED_CHUNK]).unwrap();
        let handle = directory
            .get_file_handle(Path::new(&format!("f{}", 3 * CHUNK + 7)))
            .unwrap();
        assert!(handle.read_bytes(3 * CHUNK - 10..3 * CHUNK).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
