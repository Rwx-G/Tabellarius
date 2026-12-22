//! Sealed message blobs, for the NFR-2 import only (the other stages never
//! write bodies: the engines do not hold them, AD-4).
//!
//! AD-8 and AD-9 order and format: the message is streamed into a
//! temporary file in 64 KiB AES-256-GCM chunks (random 96-bit nonce,
//! associated data = format, chunk index, final flag), while an
//! HMAC-SHA-256 under the blob-id key runs over the plaintext; the file is
//! fsynced and renamed to `blobs/ab/cd/<id>` (id = lowercase base32 of the
//! HMAC). The caller fsyncs the directories before the database commit.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{hmac, rand};

use crate::keys::{account_dek, working_key};
use crate::model::Message;
use crate::workload::Corpus;

const CHUNK: usize = 64 * 1024;
const FORMAT: u8 = 1;
const MAGIC: &[u8; 4] = b"TBB1";

pub struct BlobStore {
    root: PathBuf,
    key: LessSafeKey,
    id_key: hmac::Key,
    touched: BTreeSet<PathBuf>,
    pub bytes_plain: u64,
    pub bytes_sealed: u64,
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

struct ChunkWriter<'a> {
    out: BufWriter<File>,
    key: &'a LessSafeKey,
    mac: hmac::Context,
    pending: Vec<u8>,
    index: u64,
    sealed: u64,
}

impl ChunkWriter<'_> {
    fn seal(&mut self, last: bool) -> std::io::Result<()> {
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce).map_err(|_| std::io::Error::other("random"))?;
        let mut aad = [0u8; 10];
        aad[0] = FORMAT;
        aad[1..9].copy_from_slice(&self.index.to_be_bytes());
        aad[9] = u8::from(last);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut self.pending,
            )
            .map_err(|_| std::io::Error::other("seal"))?;
        self.out.write_all(&nonce)?;
        self.out.write_all(&self.pending)?;
        self.out.write_all(tag.as_ref())?;
        self.sealed += (12 + self.pending.len() + 16) as u64;
        self.pending.clear();
        self.index += 1;
        Ok(())
    }

    fn write(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        self.mac.update(data);
        while !data.is_empty() {
            if self.pending.len() == CHUNK {
                self.seal(false)?;
            }
            let take = (CHUNK - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(())
    }
}

impl BlobStore {
    pub fn new(root: &Path, account: u32) -> std::io::Result<Self> {
        std::fs::create_dir_all(root.join("tmp"))?;
        let dek = account_dek(account);
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &working_key(&dek, "blob-v1", "blobs", 1))
                .expect("32-byte key"),
        );
        let id_key = hmac::Key::new(
            hmac::HMAC_SHA256,
            &working_key(&dek, "blob-id-v1", "blobs", 1),
        );
        Ok(Self {
            root: root.to_path_buf(),
            key,
            id_key,
            touched: BTreeSet::new(),
            bytes_plain: 0,
            bytes_sealed: 0,
        })
    }

    /// Writes the full message of `message` sealed, fsynced and renamed into
    /// place; returns its blob id.
    pub fn write(
        &mut self,
        corpus: &Corpus,
        message: &Message,
        serial: u64,
    ) -> std::io::Result<String> {
        let temporary = self.root.join("tmp").join(format!("{serial}.tmp"));
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)?;
        let mut header = Vec::from(&MAGIC[..]);
        header.push(FORMAT);
        header.extend_from_slice(&[0, 0, 1]);
        let mut writer = ChunkWriter {
            out: BufWriter::with_capacity(CHUNK + 64, file),
            key: &self.key,
            mac: hmac::Context::with_key(&self.id_key),
            pending: Vec::with_capacity(CHUNK + 16),
            index: 0,
            sealed: header.len() as u64,
        };
        writer.out.write_all(&header)?;
        let plain = corpus.raw_message(message, &mut |bytes| writer.write(bytes))?;
        writer.seal(true)?;
        let ChunkWriter {
            out, mac, sealed, ..
        } = writer;
        let file = out.into_inner().map_err(|error| error.into_error())?;
        file.sync_all()?;
        drop(file);
        let id = base32(mac.sign().as_ref());
        let directory = self.root.join(&id[..2]).join(&id[2..4]);
        std::fs::create_dir_all(&directory)?;
        std::fs::rename(&temporary, directory.join(&id))?;
        self.touched.insert(directory);
        self.bytes_plain += plain;
        self.bytes_sealed += sealed;
        Ok(id)
    }

    /// Fsyncs every directory a rename touched since the last call, and the
    /// fan-out directories above them.
    pub fn sync_directories(&mut self) -> std::io::Result<()> {
        let mut parents = BTreeSet::new();
        for directory in std::mem::take(&mut self.touched) {
            File::open(&directory)?.sync_all()?;
            if let Some(parent) = directory.parent() {
                parents.insert(parent.to_path_buf());
            }
        }
        for parent in parents {
            File::open(&parent)?.sync_all()?;
        }
        File::open(&self.root)?.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc_4648_vectors_in_lowercase() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "my");
        assert_eq!(base32(b"fo"), "mzxq");
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
    }
}
