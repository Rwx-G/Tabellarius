//! Sealed blobs and in-memory items, format version 1. The byte format is
//! documented on the crate root.

use std::fmt;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};

use aws_lc_rs::rand;
use tabellarius_types::id::{QUEUE_BLOB_ID_BYTES, QueueBlobId};
use zeroize::Zeroizing;

use crate::blob_id::BlobId;
use crate::error::{BlobError, CryptoError, IntegrityError};
use crate::handle::{IncrementalMac, MacKey, NONCE_LEN, SealAlgorithm, SealKey, TAG_LEN};
use crate::keyring::Keyring;
use crate::working::{Dek, SealLabel};
use crate::wrapped::{KEY_GENERATION_BYTES, KeyGeneration, KeyKind};

const FORMAT_VERSION: u8 = 1;
const ALGORITHM: SealAlgorithm = SealAlgorithm::Aes256Gcm;

/// Length of the random per-blob salt, the scope of the blob's sealing key.
pub const BLOB_SALT_LEN: usize = 32;

/// Length of the blob header, format version 1.
pub const BLOB_HEADER_LEN: usize = 1 + 1 + 1 + KEY_GENERATION_BYTES + BLOB_SALT_LEN;

/// Plaintext carried by every chunk but the last, which carries 0 to
/// `CHUNK_LEN` bytes.
pub const CHUNK_LEN: usize = 64 * 1024;

/// A full chunk as stored: its ciphertext, then its tag.
pub(crate) const SEALED_CHUNK_LEN: usize = CHUNK_LEN + TAG_LEN;

const CHUNK_INDEX_LEN: usize = 8;

/// Type codes of what the final chunk binds.
const BINDING_BLOB_ID: u8 = 1;
const BINDING_ITEM_CONTEXT: u8 = 2;
const BINDING_QUEUE_BLOB_ID: u8 = 3;

/// The header of a sealed blob or item: what opening it needs besides the
/// keyring. Parsing checks the version, the algorithm and the kind code;
/// whether the header is intact is known only when the chunks
/// authenticate, since every chunk authenticates it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BlobHeader {
    kind: KeyKind,
    generation: KeyGeneration,
    salt: [u8; BLOB_SALT_LEN],
}

impl BlobHeader {
    fn new(dek: &Dek) -> Result<Self, CryptoError> {
        let mut salt = [0u8; BLOB_SALT_LEN];
        rand::fill(&mut salt)?;
        Ok(Self::with_salt(dek, salt))
    }

    pub(crate) fn with_salt(dek: &Dek, salt: [u8; BLOB_SALT_LEN]) -> Self {
        Self {
            kind: dek.kind(),
            generation: dek.generation(),
            salt,
        }
    }

    /// Parses the header at the start of `sealed`, a sealed blob or item
    /// or its first [`BLOB_HEADER_LEN`] bytes.
    pub fn parse(sealed: &[u8]) -> Result<Self, BlobError> {
        let header: &[u8; BLOB_HEADER_LEN] = sealed
            .get(..BLOB_HEADER_LEN)
            .and_then(|header| header.try_into().ok())
            .ok_or(IntegrityError::TruncatedHeader)?;
        let (version, algorithm, kind) = (header[0], header[1], header[2]);
        if version != FORMAT_VERSION {
            return Err(BlobError::UnknownVersion(version));
        }
        if algorithm != ALGORITHM.code() {
            return Err(BlobError::UnknownAlgorithm(algorithm));
        }
        let kind = KeyKind::from_code(kind).ok_or(BlobError::UnknownKind(kind))?;
        let (generation, salt) = header[3..].split_at(KEY_GENERATION_BYTES);
        let mut generation_bytes = [0u8; KEY_GENERATION_BYTES];
        generation_bytes.copy_from_slice(generation);
        let mut header = Self {
            kind,
            generation: KeyGeneration::from_be_bytes(generation_bytes),
            salt: [0u8; BLOB_SALT_LEN],
        };
        header.salt.copy_from_slice(salt);
        Ok(header)
    }

    /// The format version, 1.
    pub fn format_version(&self) -> u8 {
        FORMAT_VERSION
    }

    /// The AEAD algorithm of the chunks.
    pub fn algorithm(&self) -> SealAlgorithm {
        ALGORITHM
    }

    /// The kind of the DEK the blob is sealed under.
    pub fn key_kind(&self) -> KeyKind {
        self.kind
    }

    /// The generation of the DEK the blob is sealed under.
    pub fn key_generation(&self) -> KeyGeneration {
        self.generation
    }

    pub(crate) fn to_bytes(self) -> [u8; BLOB_HEADER_LEN] {
        let mut bytes = [0u8; BLOB_HEADER_LEN];
        bytes[0] = FORMAT_VERSION;
        bytes[1] = ALGORITHM.code();
        bytes[2] = self.kind.code();
        bytes[3..3 + KEY_GENERATION_BYTES].copy_from_slice(&self.generation.to_be_bytes());
        bytes[3 + KEY_GENERATION_BYTES..].copy_from_slice(&self.salt);
        bytes
    }

    /// The sealing key of this blob, from the DEK the header names.
    fn sealing_key(&self, dek: &Dek) -> Result<SealKey, CryptoError> {
        dek.seal_key(SealLabel::BlobSealing, &self.salt)
    }
}

impl fmt::Debug for BlobHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobHeader")
            .field("format_version", &FORMAT_VERSION)
            .field("algorithm", &ALGORITHM)
            .field("key_kind", &self.kind)
            .field("key_generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// What the final chunk binds besides the header: the id a blob must have,
/// or the record an item belongs to.
#[derive(Clone, Copy)]
pub(crate) enum Binding<'binding> {
    /// The blob id, so a blob stored under another blob's id fails.
    BlobId(&'binding BlobId),
    /// The caller's context of an item, so an item moved to another record
    /// fails.
    ItemContext(&'binding [u8]),
    /// The queue blob id its writer chose, so a queue blob stored under
    /// another id fails.
    QueueBlobId(&'binding QueueBlobId),
}

impl Binding<'_> {
    /// The binding's type code, so a blob never opens as an item or as a
    /// queue blob, and back.
    fn code(self) -> u8 {
        match self {
            Binding::BlobId(_) => BINDING_BLOB_ID,
            Binding::ItemContext(_) => BINDING_ITEM_CONTEXT,
            Binding::QueueBlobId(_) => BINDING_QUEUE_BLOB_ID,
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Binding::BlobId(blob_id) => blob_id.mac(),
            Binding::ItemContext(context) => context,
            Binding::QueueBlobId(id) => id.as_bytes(),
        }
    }
}

/// Where a chunk stands: before the end, or the final chunk with what it
/// binds.
#[derive(Clone, Copy)]
pub(crate) enum ChunkPosition<'binding> {
    Inner,
    Final(Binding<'binding>),
}

impl ChunkPosition<'_> {
    fn is_final(self) -> bool {
        matches!(self, ChunkPosition::Final(_))
    }
}

/// The key and the encoded header that every chunk of one blob uses.
struct ChunkKey {
    header: [u8; BLOB_HEADER_LEN],
    key: SealKey,
}

impl ChunkKey {
    fn new(header: BlobHeader, dek: &Dek) -> Result<Self, CryptoError> {
        Ok(Self {
            header: header.to_bytes(),
            key: header.sealing_key(dek)?,
        })
    }

    /// Selects the DEK the header names and derives the blob's key.
    fn for_opening(header: BlobHeader, keyring: &Keyring) -> Result<Self, BlobError> {
        let dek = keyring.dek(header.kind, header.generation)?;
        Ok(Self::new(header, dek)?)
    }

    fn nonce(index: u64) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[NONCE_LEN - CHUNK_INDEX_LEN..].copy_from_slice(&index.to_be_bytes());
        nonce
    }

    /// `header || index u64 || final flag u8`, then on the final chunk
    /// `binding code u8 || binding`.
    fn associated_data(&self, index: u64, position: ChunkPosition<'_>) -> Vec<u8> {
        let binding = match position {
            ChunkPosition::Inner => None,
            ChunkPosition::Final(binding) => Some(binding),
        };
        let binding_len = binding.map_or(0, |binding| 1 + binding.bytes().len());
        let mut associated_data =
            Vec::with_capacity(BLOB_HEADER_LEN + CHUNK_INDEX_LEN + 1 + binding_len);
        associated_data.extend_from_slice(&self.header);
        associated_data.extend_from_slice(&index.to_be_bytes());
        associated_data.push(u8::from(position.is_final()));
        if let Some(binding) = binding {
            associated_data.push(binding.code());
            associated_data.extend_from_slice(binding.bytes());
        }
        associated_data
    }

    /// Seals `plaintext` in place as chunk `index` and returns its tag.
    fn seal(
        &self,
        index: u64,
        position: ChunkPosition<'_>,
        plaintext: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        self.key.seal_in_place_separate_tag(
            &Self::nonce(index),
            &self.associated_data(index, position),
            plaintext,
        )
    }

    /// Opens chunk `index` (ciphertext then tag) in place and returns the
    /// plaintext length. Any failure, a chunk shorter than its tag or a
    /// final chunk bound to another id or context included, is an
    /// integrity failure of that chunk.
    fn open(
        &self,
        index: u64,
        position: ChunkPosition<'_>,
        sealed: &mut [u8],
    ) -> Result<usize, IntegrityError> {
        self.key
            .open(
                &Self::nonce(index),
                &self.associated_data(index, position),
                sealed,
            )
            .map(|plaintext| plaintext.len())
            .map_err(|_| IntegrityError::Chunk { index })
    }
}

/// Reads into `buffer` once, retrying when interrupted.
pub(crate) fn read_retrying(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Reads until `buffer` is full or the input ends; returns the bytes read.
fn read_up_to(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let read = read_retrying(reader, &mut buffer[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

/// Reads one byte, or `None` at the end of the input.
fn read_one_byte(reader: &mut impl Read) -> io::Result<Option<u8>> {
    let mut byte = [0u8; 1];
    Ok((read_retrying(reader, &mut byte)? == 1).then_some(byte[0]))
}

/// The sealing state of one blob: its key and the one chunk buffer. A full
/// chunk is sealed only once more plaintext arrives, so the chunk that
/// ends the plaintext is always the final one and is never empty unless
/// the whole plaintext is.
///
/// After any error the buffer may hold ciphertext the output never got,
/// with the index not advanced: sealing it again would reuse a nonce on
/// that ciphertext. [`BlobSealer`] therefore refuses every call after the
/// first error.
struct ChunkSealer {
    key: ChunkKey,
    buffer: Zeroizing<Vec<u8>>,
    filled: usize,
    next_index: u64,
}

impl ChunkSealer {
    fn new(header: BlobHeader, dek: &Dek) -> Result<Self, CryptoError> {
        Ok(Self {
            key: ChunkKey::new(header, dek)?,
            buffer: Zeroizing::new(vec![0u8; SEALED_CHUNK_LEN]),
            filled: 0,
            next_index: 0,
        })
    }

    fn header(&self) -> &[u8; BLOB_HEADER_LEN] {
        &self.key.header
    }

    /// Takes plaintext from `data`, sealing each full chunk that more
    /// plaintext follows.
    fn absorb(&mut self, mut data: &[u8], output: &mut impl Write) -> Result<(), BlobError> {
        while !data.is_empty() {
            if self.filled == CHUNK_LEN {
                self.seal_buffered(ChunkPosition::Inner, output)?;
            }
            let taken = data.len().min(CHUNK_LEN - self.filled);
            self.buffer[self.filled..self.filled + taken].copy_from_slice(&data[..taken]);
            self.filled += taken;
            data = &data[taken..];
        }
        Ok(())
    }

    /// Takes plaintext from `input` to its end, straight into the chunk
    /// buffer, handing each piece read to `on_plaintext`.
    fn absorb_from(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        mut on_plaintext: impl FnMut(&[u8]),
    ) -> Result<(), BlobError> {
        loop {
            if self.filled == CHUNK_LEN {
                // A full chunk is final unless one more byte follows.
                let Some(byte) = read_one_byte(input)? else {
                    return Ok(());
                };
                self.seal_buffered(ChunkPosition::Inner, output)?;
                self.buffer[0] = byte;
                self.filled = 1;
                on_plaintext(&[byte]);
            }
            let read = read_retrying(input, &mut self.buffer[self.filled..CHUNK_LEN])?;
            if read == 0 {
                return Ok(());
            }
            on_plaintext(&self.buffer[self.filled..self.filled + read]);
            self.filled += read;
        }
    }

    /// Seals the buffered plaintext as the final chunk.
    fn finish(mut self, binding: Binding<'_>, output: &mut impl Write) -> Result<(), BlobError> {
        self.seal_buffered(ChunkPosition::Final(binding), output)
    }

    fn seal_buffered(
        &mut self,
        position: ChunkPosition<'_>,
        output: &mut impl Write,
    ) -> Result<(), BlobError> {
        let length = self.filled;
        let tag = self
            .key
            .seal(self.next_index, position, &mut self.buffer[..length])?;
        self.buffer[length..length + TAG_LEN].copy_from_slice(&tag);
        output.write_all(&self.buffer[..length + TAG_LEN])?;
        self.filled = 0;
        self.next_index += 1;
        Ok(())
    }

    #[cfg(test)]
    fn buffer_capacity(&self) -> usize {
        self.buffer.capacity()
    }
}

/// The streaming part shared by [`BlobSealer`] and [`QueueBlobSealer`]:
/// the chunk sealer, the output and the poisoning that keeps a failed
/// sealer from sealing a chunk twice under one nonce.
struct SealingStream<W: Write> {
    chunks: ChunkSealer,
    output: W,
    poisoned: bool,
}

impl<W: Write> SealingStream<W> {
    /// Writes the header of `chunks` to `output` and starts the stream.
    fn start(chunks: ChunkSealer, mut output: W) -> Result<Self, BlobError> {
        output.write_all(chunks.header())?;
        Ok(Self {
            chunks,
            output,
            poisoned: false,
        })
    }

    /// Runs `step` unless an earlier step failed, and poisons the stream
    /// if this one fails.
    fn guarded<T>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<T, BlobError>,
    ) -> Result<T, BlobError> {
        if self.poisoned {
            return Err(BlobError::SealerPoisoned);
        }
        let result = step(self);
        self.poisoned = result.is_err();
        result
    }

    /// Seals everything `plaintext` yields, handing each piece read to
    /// `on_plaintext`; returns the number of bytes read.
    fn read_from(
        &mut self,
        mut plaintext: impl Read,
        mut on_plaintext: impl FnMut(&[u8]),
    ) -> Result<u64, BlobError> {
        self.guarded(|stream| {
            let mut total = 0u64;
            stream
                .chunks
                .absorb_from(&mut plaintext, &mut stream.output, |piece| {
                    on_plaintext(piece);
                    total += piece.len() as u64;
                })?;
            Ok(total)
        })
    }

    /// Takes all of `data`, handing it to `on_plaintext` once absorbed.
    fn write(&mut self, data: &[u8], on_plaintext: impl FnOnce(&[u8])) -> io::Result<usize> {
        self.guarded(|stream| {
            stream.chunks.absorb(data, &mut stream.output)?;
            on_plaintext(data);
            Ok(data.len())
        })
        .map_err(into_io_error)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.guarded(|stream| Ok(stream.output.flush()?))
            .map_err(into_io_error)
    }

    /// Seals the final chunk bound to `binding`, flushes the output and
    /// returns it.
    fn finish(mut self, binding: Binding<'_>) -> Result<W, BlobError> {
        if self.poisoned {
            return Err(BlobError::SealerPoisoned);
        }
        self.chunks.finish(binding, &mut self.output)?;
        self.output.flush()?;
        Ok(self.output)
    }
}

/// Seals a blob as it is written: the header goes out at once, each chunk
/// once it is full and more plaintext follows, the final chunk on
/// [`BlobSealer::finish`], which binds the blob id computed over the same
/// pass into it and returns that id. Beyond the caller's buffers it holds
/// one chunk buffer ([`CHUNK_LEN`] plus the tag), whatever the blob size.
///
/// The output is a valid blob only once `finish` succeeds. The first error
/// of any kind, from the input, the output or the provider, leaves the
/// sealer unusable: every later call fails with
/// [`BlobError::SealerPoisoned`] and writes nothing, so a retry can never
/// seal the same chunk twice under one nonce. Discard the output. The
/// sealer writes no file of its own: temporary file, fsync and rename
/// belong to the caller (AD-8).
///
/// It holds a working key, so it can be neither formatted nor cloned:
///
/// ```compile_fail
/// fn show(sealer: &tabellarius_crypto::BlobSealer<Vec<u8>>) -> String {
///     format!("{sealer:?}")
/// }
/// ```
///
/// ```compile_fail
/// fn copy(
///     sealer: &tabellarius_crypto::BlobSealer<Vec<u8>>,
/// ) -> tabellarius_crypto::BlobSealer<Vec<u8>> {
///     sealer.clone()
/// }
/// ```
pub struct BlobSealer<W: Write> {
    stream: SealingStream<W>,
    blob_id: IncrementalMac,
}

impl<W: Write> BlobSealer<W> {
    /// Starts a blob under the newest generation of `keyring`, with a
    /// fresh random salt, and writes its header to `output`. `blob_id_key`
    /// is the account's blob-id key.
    pub fn new(keyring: &Keyring, blob_id_key: &MacKey, output: W) -> Result<Self, BlobError> {
        let dek = keyring.newest()?;
        Self::with_header(BlobHeader::new(dek)?, dek, blob_id_key, output)
    }

    pub(crate) fn with_header(
        header: BlobHeader,
        dek: &Dek,
        blob_id_key: &MacKey,
        output: W,
    ) -> Result<Self, BlobError> {
        Ok(Self {
            stream: SealingStream::start(ChunkSealer::new(header, dek)?, output)?,
            blob_id: blob_id_key.incremental(),
        })
    }

    /// Seals everything `plaintext` yields, read to its end, reading
    /// straight into the chunk buffer. Returns the number of bytes read.
    pub fn read_from(&mut self, plaintext: impl Read) -> Result<u64, BlobError> {
        let blob_id = &mut self.blob_id;
        self.stream
            .read_from(plaintext, |piece| blob_id.update(piece))
    }

    /// Seals the final chunk, bound to the blob id, flushes the output and
    /// returns the blob id with the output.
    pub fn finish(self) -> Result<(BlobId, W), BlobError> {
        let blob_id = BlobId::from_mac(self.blob_id.finish());
        let output = self.stream.finish(Binding::BlobId(&blob_id))?;
        Ok((blob_id, output))
    }

    #[cfg(test)]
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.stream.chunks.buffer_capacity()
    }
}

impl<W: Write> Write for BlobSealer<W> {
    /// Takes all of `data` or fails; after a failure the sealer is
    /// poisoned.
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let blob_id = &mut self.blob_id;
        self.stream.write(data, |data| blob_id.update(data))
    }

    /// Flushes the output. Buffered plaintext stays buffered: a chunk is
    /// sealed only when it is full and more follows, or on
    /// [`BlobSealer::finish`].
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Seals a queue blob as it is written, like [`BlobSealer`], except that
/// its id is not computed from the content: the writer draws it at random
/// ([`new_queue_blob_id`]) before sealing, and [`QueueBlobSealer::finish`]
/// binds that id into the final chunk (binding type 3), so the blob opens
/// only under it ([`open_queue_blob`]). Queue blobs are sealed under the
/// server DEK keyring (AD-9). The same rules hold as for [`BlobSealer`]:
/// one chunk buffer, poisoned by the first error, no file of its own.
///
/// It holds a working key, so it can be neither formatted nor cloned:
///
/// ```compile_fail
/// fn show(sealer: &tabellarius_crypto::QueueBlobSealer<Vec<u8>>) -> String {
///     format!("{sealer:?}")
/// }
/// ```
pub struct QueueBlobSealer<W: Write> {
    stream: SealingStream<W>,
    id: QueueBlobId,
}

impl<W: Write> QueueBlobSealer<W> {
    /// Starts the queue blob `id` under the newest generation of
    /// `keyring`, with a fresh random salt, and writes its header to
    /// `output`. A keyring of any kind but server DEKs is refused: queue
    /// blobs are sealed under the server DEK (AD-9).
    pub fn new(keyring: &Keyring, id: QueueBlobId, output: W) -> Result<Self, BlobError> {
        require_server_deks(keyring)?;
        let dek = keyring.newest()?;
        Self::with_header(BlobHeader::new(dek)?, dek, id, output)
    }

    pub(crate) fn with_header(
        header: BlobHeader,
        dek: &Dek,
        id: QueueBlobId,
        output: W,
    ) -> Result<Self, BlobError> {
        Ok(Self {
            stream: SealingStream::start(ChunkSealer::new(header, dek)?, output)?,
            id,
        })
    }

    /// Seals everything `plaintext` yields, read to its end, reading
    /// straight into the chunk buffer. Returns the number of bytes read.
    pub fn read_from(&mut self, plaintext: impl Read) -> Result<u64, BlobError> {
        self.stream.read_from(plaintext, |_| {})
    }

    /// Seals the final chunk, bound to the queue blob id, flushes the
    /// output and returns it.
    pub fn finish(self) -> Result<W, BlobError> {
        self.stream.finish(Binding::QueueBlobId(&self.id))
    }
}

impl<W: Write> Write for QueueBlobSealer<W> {
    /// Takes all of `data` or fails; after a failure the sealer is
    /// poisoned.
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.write(data, |_| {})
    }

    /// Flushes the output; buffered plaintext stays buffered, as with
    /// [`BlobSealer`].
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A new queue blob id: [`QUEUE_BLOB_ID_BYTES`] bytes from the system's
/// random generator, so two queue blobs never share an id.
pub fn new_queue_blob_id() -> Result<QueueBlobId, CryptoError> {
    let mut bytes = [0u8; QUEUE_BLOB_ID_BYTES];
    rand::fill(&mut bytes)?;
    Ok(QueueBlobId::from_bytes(bytes))
}

fn into_io_error(error: BlobError) -> io::Error {
    match error {
        BlobError::Io(error) => error,
        other => io::Error::other(other),
    }
}

/// Seals everything `plaintext` yields into `output` under the newest
/// generation of `keyring` and returns the blob id under `blob_id_key`,
/// computed in the same pass and bound into the final chunk.
pub fn seal_blob(
    keyring: &Keyring,
    blob_id_key: &MacKey,
    plaintext: impl Read,
    output: impl Write,
) -> Result<BlobId, BlobError> {
    let mut sealer = BlobSealer::new(keyring, blob_id_key, output)?;
    sealer.read_from(plaintext)?;
    let (blob_id, _) = sealer.finish()?;
    Ok(blob_id)
}

/// Seals everything `plaintext` yields into `output` as the queue blob
/// `id`, under the newest generation of `keyring` (the server DEKs), and
/// returns the plaintext length.
pub fn seal_queue_blob(
    keyring: &Keyring,
    id: QueueBlobId,
    plaintext: impl Read,
    output: impl Write,
) -> Result<u64, BlobError> {
    let mut sealer = QueueBlobSealer::new(keyring, id, output)?;
    let length = sealer.read_from(plaintext)?;
    sealer.finish()?;
    Ok(length)
}

/// One authenticated chunk, opened in place in the opener's buffer.
pub(crate) struct OpenedChunk<'buffer> {
    pub(crate) index: u64,
    pub(crate) is_final: bool,
    /// The whole chunk buffer; the plaintext is its first
    /// `plaintext_len` bytes, and there is room after it for a tag.
    pub(crate) buffer: &'buffer mut [u8],
    pub(crate) plaintext_len: usize,
}

/// Reads a sealed blob chunk by chunk with one chunk buffer, plus one byte
/// of lookahead to tell whether a full chunk ends the stream. The final
/// chunk must be bound to the expected blob or queue blob id.
pub(crate) struct ChunkOpener<'id, R: Read> {
    input: R,
    key: ChunkKey,
    expected: Binding<'id>,
    buffer: Zeroizing<Vec<u8>>,
    lookahead: Option<u8>,
    next_index: u64,
    finished: bool,
}

impl<'id, R: Read> ChunkOpener<'id, R> {
    pub(crate) fn new(
        keyring: &Keyring,
        expected: Binding<'id>,
        mut input: R,
    ) -> Result<Self, BlobError> {
        let mut header_bytes = [0u8; BLOB_HEADER_LEN];
        let read = read_up_to(&mut input, &mut header_bytes)?;
        let header = BlobHeader::parse(&header_bytes[..read])?;
        Ok(Self {
            input,
            key: ChunkKey::for_opening(header, keyring)?,
            expected,
            buffer: Zeroizing::new(vec![0u8; SEALED_CHUNK_LEN]),
            lookahead: None,
            next_index: 0,
            finished: false,
        })
    }

    /// The next chunk once it authenticates, or `None` after the final
    /// chunk. A chunk that does not authenticate yields no plaintext; the
    /// caller must then treat the whole blob as invalid.
    pub(crate) fn next_chunk(&mut self) -> Result<Option<OpenedChunk<'_>>, BlobError> {
        if self.finished {
            return Ok(None);
        }
        let mut filled = 0;
        if let Some(byte) = self.lookahead.take() {
            self.buffer[0] = byte;
            filled = 1;
        }
        filled += read_up_to(&mut self.input, &mut self.buffer[filled..])?;
        let index = self.next_index;
        if filled == 0 {
            // Only the first read can be empty: after a full chunk, either
            // the lookahead byte starts the next chunk or that chunk was
            // the final one.
            return Err(IntegrityError::NoChunk.into());
        }
        let is_final = if filled == SEALED_CHUNK_LEN {
            self.lookahead = read_one_byte(&mut self.input)?;
            self.lookahead.is_none()
        } else {
            true
        };
        let position = if is_final {
            ChunkPosition::Final(self.expected)
        } else {
            ChunkPosition::Inner
        };
        let plaintext_len = self.key.open(index, position, &mut self.buffer[..filled])?;
        self.next_index += 1;
        self.finished = is_final;
        Ok(Some(OpenedChunk {
            index,
            is_final,
            buffer: &mut self.buffer,
            plaintext_len,
        }))
    }

    #[cfg(test)]
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.buffer.capacity()
    }
}

/// Opens the sealed blob `expected_id` names from `sealed` into `output`,
/// chunk by chunk, with the generation of `keyring` its header names, and
/// returns the plaintext length. Each chunk reaches `output` only after it
/// authenticates; a damaged chunk yields none of its plaintext. The final
/// chunk authenticates only under the id the blob was sealed with, so
/// another blob stored under `expected_id` fails there. On any error the
/// plaintext already written is part of an invalid blob and must be
/// discarded.
pub fn open_blob(
    keyring: &Keyring,
    expected_id: &BlobId,
    sealed: impl Read,
    output: impl Write,
) -> Result<u64, BlobError> {
    open_bound(keyring, Binding::BlobId(expected_id), sealed, output)
}

/// Opens the sealed queue blob `expected_id` names from `sealed` into
/// `output`, as [`open_blob`] opens a blob: chunk by chunk, each written
/// once it authenticates, the final chunk only under the id the queue blob
/// was sealed with. Returns the plaintext length. A keyring of any kind but
/// server DEKs is refused.
pub fn open_queue_blob(
    keyring: &Keyring,
    expected_id: &QueueBlobId,
    sealed: impl Read,
    output: impl Write,
) -> Result<u64, BlobError> {
    require_server_deks(keyring)?;
    open_bound(keyring, Binding::QueueBlobId(expected_id), sealed, output)
}

/// Opens the chunks of a sealed blob from any place, for whoever needs a part
/// of it: a chunk that is not asked for is neither read nor checked. It holds
/// one chunk, whatever the size of the blob.
///
/// Each chunk authenticates by itself at its place in the blob its header
/// names. The last one alone is bound to the blob id and to the end of the
/// blob, so the caller says how long the blob is: one that lost its end is
/// refused before anything of it is given.
pub struct BlobReader<R> {
    input: R,
    key: ChunkKey,
    id: BlobId,
    chunks: u64,
    buffer: Zeroizing<Vec<u8>>,
    /// The chunk in the buffer, and the length of its plaintext.
    held: Option<(u64, usize)>,
}

impl<R: Read + Seek> BlobReader<R> {
    /// Reads the header of `input`, the sealed blob `id` names, whose
    /// plaintext has `len` bytes.
    pub fn new(keyring: &Keyring, id: BlobId, len: u64, mut input: R) -> Result<Self, BlobError> {
        let sealed_len = input.seek(SeekFrom::End(0))?;
        input.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; BLOB_HEADER_LEN];
        let read = read_up_to(&mut input, &mut header)?;
        let header = BlobHeader::parse(&header[..read])?;
        let body = sealed_len.saturating_sub(BLOB_HEADER_LEN as u64);
        if body == 0 {
            return Err(IntegrityError::NoChunk.into());
        }
        let chunks = body.div_ceil(SEALED_CHUNK_LEN as u64);
        let found = body.saturating_sub(chunks * TAG_LEN as u64);
        if found != len {
            return Err(IntegrityError::Length { len, found }.into());
        }
        Ok(Self {
            input,
            key: ChunkKey::for_opening(header, keyring)?,
            id,
            chunks,
            buffer: Zeroizing::new(vec![0u8; SEALED_CHUNK_LEN]),
            held: None,
        })
    }

    /// The plaintext from `position` to the end of its chunk, once the chunk
    /// authenticates: nothing at the end of the blob or past it.
    pub fn at(&mut self, position: u64) -> Result<&[u8], BlobError> {
        let index = position / CHUNK_LEN as u64;
        if index >= self.chunks {
            return Ok(&[]);
        }
        let plaintext_len = match self.held {
            Some((held, len)) if held == index => len,
            _ => self.open(index)?,
        };
        let start = (position % CHUNK_LEN as u64) as usize;
        Ok(self.buffer[..plaintext_len]
            .get(start..)
            .unwrap_or_default())
    }

    fn open(&mut self, index: u64) -> Result<usize, BlobError> {
        self.held = None;
        let start = BLOB_HEADER_LEN as u64 + index * SEALED_CHUNK_LEN as u64;
        self.input.seek(SeekFrom::Start(start))?;
        let filled = read_up_to(&mut self.input, &mut self.buffer)?;
        let position = if index + 1 == self.chunks {
            ChunkPosition::Final(Binding::BlobId(&self.id))
        } else {
            ChunkPosition::Inner
        };
        let len = self.key.open(index, position, &mut self.buffer[..filled])?;
        self.held = Some((index, len));
        Ok(len)
    }
}

/// Refuses a keyring that does not hold server DEKs, for a queue blob.
fn require_server_deks(keyring: &Keyring) -> Result<(), BlobError> {
    if keyring.kind() == KeyKind::ServerDek {
        Ok(())
    } else {
        Err(BlobError::Key(CryptoError::KeyringKind {
            keyring: KeyKind::ServerDek,
            found: keyring.kind(),
        }))
    }
}

fn open_bound(
    keyring: &Keyring,
    expected: Binding<'_>,
    sealed: impl Read,
    mut output: impl Write,
) -> Result<u64, BlobError> {
    let mut opener = ChunkOpener::new(keyring, expected, sealed)?;
    let mut total = 0u64;
    while let Some(chunk) = opener.next_chunk()? {
        output.write_all(&chunk.buffer[..chunk.plaintext_len])?;
        total += chunk.plaintext_len as u64;
    }
    output.flush()?;
    Ok(total)
}

/// Re-seals the blob `blob_id` names under the newest generation of
/// `keyring` with a fresh salt, chunk by chunk in one chunk buffer: each
/// chunk is opened in place and sealed again at the same index, the final
/// one bound to the same id. The plaintext, and so the blob id, stays the
/// same. As with [`open_blob`], the output is a valid blob only if this
/// succeeds.
pub fn reseal_blob(
    keyring: &Keyring,
    blob_id: &BlobId,
    sealed: impl Read,
    mut output: impl Write,
) -> Result<BlobHeader, BlobError> {
    let mut opener = ChunkOpener::new(keyring, Binding::BlobId(blob_id), sealed)?;
    let newest = keyring.newest()?;
    let header = BlobHeader::new(newest)?;
    let key = ChunkKey::new(header, newest)?;
    output.write_all(&key.header)?;
    while let Some(chunk) = opener.next_chunk()? {
        let length = chunk.plaintext_len;
        let position = if chunk.is_final {
            ChunkPosition::Final(Binding::BlobId(blob_id))
        } else {
            ChunkPosition::Inner
        };
        let tag = key.seal(chunk.index, position, &mut chunk.buffer[..length])?;
        chunk.buffer[length..length + TAG_LEN].copy_from_slice(&tag);
        output.write_all(&chunk.buffer[..length + TAG_LEN])?;
    }
    output.flush()?;
    Ok(header)
}

/// Seals a small value in memory, in the blob format, under the newest
/// generation of `keyring`. `context` names the record the value belongs
/// to (table, row, field) and is bound into the final chunk, so the value
/// opens only with the same context.
pub fn seal_item(
    keyring: &Keyring,
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, BlobError> {
    let dek = keyring.newest()?;
    seal_in_memory(
        BlobHeader::new(dek)?,
        dek,
        Binding::ItemContext(context),
        plaintext,
    )
}

/// Seals `plaintext` in memory under `header`, the final chunk bound to
/// `binding`: an item, or in tests the reference form of a blob.
pub(crate) fn seal_in_memory(
    header: BlobHeader,
    dek: &Dek,
    binding: Binding<'_>,
    plaintext: &[u8],
) -> Result<Vec<u8>, BlobError> {
    let key = ChunkKey::new(header, dek)?;
    let chunk_count = plaintext.len().div_ceil(CHUNK_LEN).max(1);
    let mut sealed = Vec::with_capacity(BLOB_HEADER_LEN + plaintext.len() + chunk_count * TAG_LEN);
    sealed.extend_from_slice(&key.header);
    let mut chunks = plaintext.chunks(CHUNK_LEN);
    for index in 0..chunk_count {
        let chunk = chunks.next().unwrap_or_default();
        let start = sealed.len();
        sealed.extend_from_slice(chunk);
        let position = if index + 1 == chunk_count {
            ChunkPosition::Final(binding)
        } else {
            ChunkPosition::Inner
        };
        let tag = key.seal(index as u64, position, &mut sealed[start..])?;
        sealed.extend_from_slice(&tag);
    }
    Ok(sealed)
}

/// Opens a value sealed by [`seal_item`] with the same `context`, under
/// the generation of `keyring` its header names. It returns the plaintext
/// only if every chunk authenticates, and nothing otherwise; another
/// context fails at the final chunk.
pub fn open_item(keyring: &Keyring, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>, BlobError> {
    let header = BlobHeader::parse(sealed)?;
    let key = ChunkKey::for_opening(header, keyring)?;
    let body = &sealed[BLOB_HEADER_LEN..];
    if body.is_empty() {
        return Err(IntegrityError::NoChunk.into());
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(body.len()));
    let chunk_count = body.len().div_ceil(SEALED_CHUNK_LEN);
    for (index, sealed_chunk) in body.chunks(SEALED_CHUNK_LEN).enumerate() {
        let start = plaintext.len();
        plaintext.extend_from_slice(sealed_chunk);
        let position = if index + 1 == chunk_count {
            ChunkPosition::Final(Binding::ItemContext(context))
        } else {
            ChunkPosition::Inner
        };
        let length = key.open(index as u64, position, &mut plaintext[start..])?;
        plaintext.truncate(start + length);
    }
    Ok(std::mem::take(&mut *plaintext))
}

/// Seals chunks at the positions given, for tests that build blobs no
/// sealer would.
#[cfg(test)]
pub(crate) fn seal_chunks_at(
    header: BlobHeader,
    dek: &Dek,
    chunks: &[(&[u8], ChunkPosition<'_>)],
) -> Vec<u8> {
    let key = ChunkKey::new(header, dek).expect("blob key");
    let mut sealed = key.header.to_vec();
    for (index, (plaintext, position)) in chunks.iter().enumerate() {
        let start = sealed.len();
        sealed.extend_from_slice(plaintext);
        let tag = key
            .seal(index as u64, *position, &mut sealed[start..])
            .expect("chunk sealed");
        sealed.extend_from_slice(&tag);
    }
    sealed
}
