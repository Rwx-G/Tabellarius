//! The story 1.8 matrix: blob and item sealing, the streaming bound,
//! tampering, splicing and substitution, headers, rotation, failing
//! inputs and outputs, and blob ids, with known answers for the format;
//! and the queue blobs of story 1.15, sealed under an id their writer
//! chose.
//!
//! The known answers and the checked-in fixture come from
//! `crates/crypto/tests/kat/blob_kat.py`, written from the format
//! description on the crate root (Python standard library HKDF, HMAC and
//! base32, pyca/cryptography AES-256-GCM); its header says how to run it.

use std::io::{self, BufWriter, Cursor, ErrorKind, Read, Write};
use std::ops::Range;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand;
use zeroize::Zeroizing;

use tabellarius_types::id::QueueBlobId;

use crate::blob::{
    BLOB_HEADER_LEN, BLOB_SALT_LEN, Binding, BlobHeader, BlobReader, BlobSealer, CHUNK_LEN,
    ChunkOpener, ChunkPosition, QueueBlobSealer, SEALED_CHUNK_LEN, new_queue_blob_id, open_blob,
    open_item, open_queue_blob, reseal_blob, seal_blob, seal_chunks_at, seal_in_memory, seal_item,
    seal_queue_blob,
};
use crate::blob_id::{BLOB_ID_LEN, BlobId};
use crate::error::{BlobError, BlobIdError, CryptoError, IntegrityError};
use crate::handle::{MAC_TAG_LEN, MacKey, SealAlgorithm, TAG_LEN};
use crate::kdf::KEY_LEN;
use crate::keyring::Keyring;
use crate::tests::{counting_from, generation, hex, kat_dek_bytes, unhex};
use crate::working::Dek;
use crate::wrapped::KeyKind;

const SIZES: [usize; 6] = [0, 1, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN];
const ITEM_CONTEXT: &[u8] = b"account 7, message 42, subject";

fn random_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    rand::fill(&mut key).expect("random key");
    key
}

fn dek_from(kind: KeyKind, generation_value: u32, key: [u8; KEY_LEN]) -> Dek {
    Dek::new(
        kind,
        generation(generation_value),
        Box::new(Zeroizing::new(key)),
    )
}

/// A keyring holding the given generations of `kind`, each from its key.
fn keyring_of(kind: KeyKind, generations: &[(u32, [u8; KEY_LEN])]) -> Keyring {
    let mut keyring = Keyring::new(kind).expect("a DEK kind");
    for &(generation_value, key) in generations {
        keyring
            .insert(dek_from(kind, generation_value, key))
            .expect("generation inserted");
    }
    keyring
}

fn account_keyring() -> Keyring {
    keyring_of(KeyKind::AccountDek, &[(1, random_key())])
}

fn blob_id_key() -> MacKey {
    MacKey::new(&random_key())
}

fn pattern_byte(position: u64) -> u8 {
    (position % 251) as u8
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length as u64).map(pattern_byte).collect()
}

fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    rand::fill(&mut bytes).expect("random bytes");
    bytes
}

fn chunk_count(plaintext_len: usize) -> usize {
    plaintext_len.div_ceil(CHUNK_LEN).max(1)
}

fn sealed_len(plaintext_len: usize) -> usize {
    BLOB_HEADER_LEN + plaintext_len + chunk_count(plaintext_len) * TAG_LEN
}

/// The byte range of each chunk of a sealed blob or item.
fn chunk_ranges(sealed: &[u8]) -> Vec<Range<usize>> {
    (BLOB_HEADER_LEN..sealed.len())
        .step_by(SEALED_CHUNK_LEN)
        .map(|start| start..(start + SEALED_CHUNK_LEN).min(sealed.len()))
        .collect()
}

fn seal_stream(keyring: &Keyring, key: &MacKey, plaintext: &[u8]) -> (Vec<u8>, BlobId) {
    let mut sealed = Vec::new();
    let blob_id = seal_blob(keyring, key, plaintext, &mut sealed).expect("sealed");
    (sealed, blob_id)
}

/// Opens through the streaming opener, returning what reached the output
/// and the outcome.
fn open_stream(
    keyring: &Keyring,
    blob_id: &BlobId,
    sealed: &[u8],
) -> (Vec<u8>, Result<u64, BlobError>) {
    let mut output = Vec::new();
    let result = open_blob(keyring, blob_id, sealed, &mut output);
    (output, result)
}

/// How a sealed value is opened: as a blob under its id, or as an item
/// under [`ITEM_CONTEXT`].
#[derive(Clone, Copy, Debug)]
enum Opening<'id> {
    Blob(&'id BlobId),
    Item,
}

/// What the opener handed out, and the outcome.
fn open_as(
    keyring: &Keyring,
    opening: Opening<'_>,
    sealed: &[u8],
) -> (Vec<u8>, Result<(), BlobError>) {
    match opening {
        Opening::Blob(blob_id) => {
            let (output, result) = open_stream(keyring, blob_id, sealed);
            (output, result.map(drop))
        }
        Opening::Item => match open_item(keyring, ITEM_CONTEXT, sealed) {
            Ok(plaintext) => (plaintext, Ok(())),
            Err(error) => (Vec::new(), Err(error)),
        },
    }
}

/// Asserts that a damaged value fails at chunk `index`, that the streaming
/// opener handed out exactly the chunks before it, and that the item
/// opener handed out nothing.
fn assert_fails_at_chunk(
    keyring: &Keyring,
    opening: Opening<'_>,
    damaged: &[u8],
    plaintext: &[u8],
    index: u64,
    case: &str,
) {
    let (output, result) = open_as(keyring, opening, damaged);
    assert!(
        matches!(result, Err(BlobError::Integrity(IntegrityError::Chunk { index: found })) if found == index),
        "{case} ({opening:?}): expected chunk {index} to fail, got {result:?}"
    );
    let handed_out = match opening {
        Opening::Blob(_) => (index as usize * CHUNK_LEN).min(plaintext.len()),
        Opening::Item => 0,
    };
    assert!(
        output == plaintext[..handed_out],
        "{case} ({opening:?}): {} bytes handed out, expected {handed_out}",
        output.len()
    );
}

fn splice(sealed: &[u8], range: Range<usize>, replacement: &[u8]) -> Vec<u8> {
    let mut spliced = sealed[..range.start].to_vec();
    spliced.extend_from_slice(replacement);
    spliced.extend_from_slice(&sealed[range.end..]);
    spliced
}

/// One plaintext of four chunks (three full, one short), sealed as a blob
/// and as an item under the same keyring.
struct FourChunks {
    plaintext: Vec<u8>,
    blob: Vec<u8>,
    blob_id: BlobId,
    item: Vec<u8>,
}

impl FourChunks {
    fn new(keyring: &Keyring) -> Self {
        let plaintext = random_bytes(3 * CHUNK_LEN + 100);
        let (blob, blob_id) = seal_stream(keyring, &blob_id_key(), &plaintext);
        let item = seal_item(keyring, ITEM_CONTEXT, &plaintext).expect("sealed");
        assert_eq!(chunk_ranges(&blob).len(), 4);
        assert_eq!(chunk_ranges(&item), chunk_ranges(&blob));
        Self {
            plaintext,
            blob,
            blob_id,
            item,
        }
    }

    fn forms(&self) -> [(Opening<'_>, &[u8]); 2] {
        [
            (Opening::Blob(&self.blob_id), &self.blob),
            (Opening::Item, &self.item),
        ]
    }
}

/// Yields at most the next size of `sizes` per read, cycling.
struct OddPieces<R> {
    inner: R,
    sizes: &'static [usize],
    next: usize,
}

impl<R: Read> Read for OddPieces<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = self.sizes[self.next % self.sizes.len()];
        self.next += 1;
        let length = limit.min(buffer.len());
        self.inner.read(&mut buffer[..length])
    }
}

const ODD_SIZES: &[usize] = &[1, 7919, 65_537, 13, 100_003, 4093, 65_536, 2];

fn odd_pieces<R: Read>(inner: R) -> OddPieces<R> {
    OddPieces {
        inner,
        sizes: ODD_SIZES,
        next: 0,
    }
}

/// Fails with `Interrupted` before every real read.
struct Interrupting<R> {
    inner: R,
    interrupted_last: bool,
}

impl<R: Read> Read for Interrupting<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interrupted_last = !self.interrupted_last;
        if self.interrupted_last {
            return Err(io::Error::from(ErrorKind::Interrupted));
        }
        self.inner.read(buffer)
    }
}

fn interrupting<R: Read>(inner: R) -> Interrupting<R> {
    Interrupting {
        inner,
        interrupted_last: false,
    }
}

/// Yields `remaining` bytes, then fails.
struct FailAfter<R> {
    inner: R,
    remaining: usize,
}

impl<R: Read> Read for FailAfter<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::other("input failed"));
        }
        let length = buffer.len().min(self.remaining);
        let read = self.inner.read(&mut buffer[..length])?;
        self.remaining -= read;
        Ok(read)
    }
}

/// Fails the `fail_on`-th write call once, then accepts everything,
/// keeping what it accepted.
struct FlakyWriter {
    accepted: Vec<u8>,
    writes: usize,
    fail_on: usize,
}

impl FlakyWriter {
    fn failing_on(fail_on: usize) -> Self {
        Self {
            accepted: Vec::new(),
            writes: 0,
            fail_on,
        }
    }
}

impl Write for FlakyWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if self.writes == self.fail_on {
            return Err(io::Error::other("disk full"));
        }
        self.accepted.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn is_poisoned(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<BlobError>()),
        Some(BlobError::SealerPoisoned)
    )
}

/// The pattern plaintext, generated as it is read.
struct PatternReader {
    position: u64,
    length: u64,
}

impl Read for PatternReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = usize::try_from(self.length - self.position).unwrap_or(usize::MAX);
        let length = buffer.len().min(remaining);
        for byte in &mut buffer[..length] {
            *byte = pattern_byte(self.position);
            self.position += 1;
        }
        Ok(length)
    }
}

/// The bytes the sealers must write for `plaintext` under `header`.
fn reference_blob(header: BlobHeader, dek: &Dek, key: &MacKey, plaintext: &[u8]) -> Vec<u8> {
    let blob_id = BlobId::from_mac(key.sign(plaintext));
    seal_in_memory(header, dek, Binding::BlobId(&blob_id), plaintext).expect("sealed")
}

// Sizes

#[test]
fn every_size_round_trips_as_a_blob_and_as_an_item() {
    let keyring = account_keyring();
    let key = blob_id_key();
    for size in SIZES {
        let plaintext = random_bytes(size);
        let expected_id = BlobId::compute(&key, &plaintext[..]).expect("blob id");

        let (sealed, blob_id) = seal_stream(&keyring, &key, &plaintext);
        assert_eq!(sealed.len(), sealed_len(size), "size {size}");
        assert_eq!(blob_id, expected_id, "size {size}");
        let (opened, result) = open_stream(&keyring, &blob_id, &sealed);
        assert_eq!(result.expect("opened"), size as u64);
        assert!(opened == plaintext, "size {size}: stream round trip");

        let mut sealer = BlobSealer::new(&keyring, &key, Vec::new()).expect("sealer");
        for piece in plaintext.chunks(4093) {
            sealer.write_all(piece).expect("written");
        }
        let (written_id, written) = sealer.finish().expect("finished");
        assert_eq!(written_id, expected_id, "size {size}");
        assert_eq!(written.len(), sealed_len(size), "size {size}");
        let (opened, result) = open_stream(&keyring, &written_id, &written);
        result.expect("opened");
        assert!(opened == plaintext, "size {size}: write path");

        let item = seal_item(&keyring, ITEM_CONTEXT, &plaintext).expect("sealed");
        assert_eq!(item.len(), sealed_len(size), "size {size}");
        assert!(open_item(&keyring, ITEM_CONTEXT, &item).expect("opened") == plaintext);
    }
}

#[test]
fn both_stream_sealer_paths_write_the_reference_bytes() {
    let dek = dek_from(KeyKind::AccountDek, 2, random_key());
    let key = blob_id_key();
    let header = BlobHeader::with_salt(&dek, counting_from(0x10));
    for size in SIZES {
        let plaintext = random_bytes(size);
        let reference = reference_blob(header, &dek, &key, &plaintext);

        let mut from_reader =
            BlobSealer::with_header(header, &dek, &key, Vec::new()).expect("sealer");
        from_reader
            .read_from(odd_pieces(&plaintext[..]))
            .expect("read");
        let (_, from_reader) = from_reader.finish().expect("finished");
        assert!(from_reader == reference, "size {size}: reader path");

        let mut from_writes =
            BlobSealer::with_header(header, &dek, &key, Vec::new()).expect("sealer");
        for piece in plaintext.chunks(CHUNK_LEN) {
            from_writes.write_all(piece).expect("written");
        }
        let (_, from_writes) = from_writes.finish().expect("finished");
        assert!(from_writes == reference, "size {size}: write path");
    }
}

#[test]
fn a_blob_ending_on_an_empty_final_chunk_opens() {
    let dek = dek_from(KeyKind::AccountDek, 1, random_key());
    let header = BlobHeader::with_salt(&dek, counting_from(0x30));
    let plaintext = random_bytes(CHUNK_LEN);
    let blob_id = BlobId::from_mac(blob_id_key().sign(&plaintext));
    let sealed = seal_chunks_at(
        header,
        &dek,
        &[
            (&plaintext, ChunkPosition::Inner),
            (b"", ChunkPosition::Final(Binding::BlobId(&blob_id))),
        ],
    );
    let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
    keyring.insert(dek).expect("inserted");
    let (opened, result) = open_stream(&keyring, &blob_id, &sealed);
    result.expect("opened");
    assert!(opened == plaintext);
}

// Streaming bound

#[test]
fn fifty_megabytes_seal_and_open_with_one_chunk_buffer() {
    const LENGTH: u64 = 50 * 1024 * 1024 + 7;
    const ONE_CHUNK_AND_TAG: usize = CHUNK_LEN + TAG_LEN;
    let keyring = account_keyring();
    let key = blob_id_key();

    let mut reader = odd_pieces(PatternReader {
        position: 0,
        length: LENGTH,
    });
    let mut sealer = BlobSealer::new(&keyring, &key, Vec::new()).expect("sealer");
    let mut read = 0;
    loop {
        let piece = sealer.read_from((&mut reader).take(999_983)).expect("read");
        assert!(sealer.buffer_capacity() <= ONE_CHUNK_AND_TAG);
        if piece == 0 {
            break;
        }
        read += piece;
    }
    assert_eq!(read, LENGTH);
    let (blob_id, sealed) = sealer.finish().expect("finished");
    assert_eq!(sealed.len() as u64, sealed_len(LENGTH as usize) as u64);

    let mut opener = ChunkOpener::new(&keyring, Binding::BlobId(&blob_id), odd_pieces(&sealed[..]))
        .expect("opener");
    let mut position = 0u64;
    let mut reopened_id = key.incremental();
    while let Some(chunk) = opener.next_chunk().expect("chunk authenticates") {
        let plaintext = &chunk.buffer[..chunk.plaintext_len];
        assert!(
            plaintext
                .iter()
                .zip(position..)
                .all(|(&byte, at)| byte == pattern_byte(at)),
            "chunk {} differs",
            chunk.index
        );
        reopened_id.update(plaintext);
        position += plaintext.len() as u64;
        assert!(opener.buffer_capacity() <= ONE_CHUNK_AND_TAG);
    }
    assert_eq!(position, LENGTH);
    assert_eq!(BlobId::from_mac(reopened_id.finish()), blob_id);

    let mut writes = BlobSealer::new(&keyring, &key, io::sink()).expect("sealer");
    let mut source = odd_pieces(PatternReader {
        position: 0,
        length: LENGTH,
    });
    let mut piece = vec![0u8; 100_003];
    loop {
        let length = source.read(&mut piece).expect("read");
        if length == 0 {
            break;
        }
        writes.write_all(&piece[..length]).expect("written");
        assert!(writes.buffer_capacity() <= ONE_CHUNK_AND_TAG);
    }
    let (written_id, _) = writes.finish().expect("finished");
    assert_eq!(written_id, blob_id);
}

// Failing and interrupted inputs and outputs

#[test]
fn a_sealer_refuses_every_call_after_an_output_error() {
    let keyring = account_keyring();
    let key = blob_id_key();
    let plaintext = random_bytes(CHUNK_LEN + 1);

    // Write path: the header is write 1, chunk 0 is write 2.
    let mut output = FlakyWriter::failing_on(2);
    let mut sealer = BlobSealer::new(&keyring, &key, &mut output).expect("sealer");
    sealer.write_all(&plaintext[..CHUNK_LEN]).expect("buffered");
    let error = sealer
        .write_all(&plaintext[CHUNK_LEN..])
        .expect_err("chunk 0 cannot be written");
    assert!(!is_poisoned(&error), "the first error is the output's own");
    let retried = sealer
        .write_all(&plaintext[CHUNK_LEN..])
        .expect_err("refused");
    assert!(is_poisoned(&retried), "{retried:?}");
    assert!(is_poisoned(&sealer.flush().expect_err("refused")));
    assert!(matches!(
        sealer.read_from(&plaintext[..]),
        Err(BlobError::SealerPoisoned)
    ));
    assert!(matches!(sealer.finish(), Err(BlobError::SealerPoisoned)));
    assert_eq!(
        output.accepted.len(),
        BLOB_HEADER_LEN,
        "nothing after the header"
    );

    // Reader path.
    let mut output = FlakyWriter::failing_on(2);
    let mut sealer = BlobSealer::new(&keyring, &key, &mut output).expect("sealer");
    assert!(matches!(
        sealer.read_from(&plaintext[..]),
        Err(BlobError::Io(_))
    ));
    assert!(matches!(
        sealer.read_from(&plaintext[..]),
        Err(BlobError::SealerPoisoned)
    ));
    assert!(matches!(sealer.finish(), Err(BlobError::SealerPoisoned)));
    assert_eq!(output.accepted.len(), BLOB_HEADER_LEN);

    // A buffering writer above the sealer retries its buffer on flush:
    // the sealer refuses it.
    let mut output = FlakyWriter::failing_on(2);
    let sealer = BlobSealer::new(&keyring, &key, &mut output).expect("sealer");
    let mut buffered = BufWriter::with_capacity(2 * CHUNK_LEN, sealer);
    buffered.write_all(&plaintext).expect("buffered");
    assert!(buffered.flush().is_err());
    assert!(buffered.flush().is_err());
    drop(buffered);
    assert_eq!(output.accepted.len(), BLOB_HEADER_LEN);
}

#[test]
fn a_sealer_refuses_every_call_after_an_input_error() {
    let keyring = account_keyring();
    let plaintext = random_bytes(CHUNK_LEN + 10);
    let mut output = Vec::new();
    let mut sealer = BlobSealer::new(&keyring, &blob_id_key(), &mut output).expect("sealer");
    let failing = FailAfter {
        inner: &plaintext[..],
        remaining: CHUNK_LEN + 3,
    };
    assert!(matches!(sealer.read_from(failing), Err(BlobError::Io(_))));
    assert!(matches!(
        sealer.read_from(&plaintext[..]),
        Err(BlobError::SealerPoisoned)
    ));
    assert!(sealer.write_all(b"more").is_err());
    let written_before_finish = output.len();
    assert!(written_before_finish <= BLOB_HEADER_LEN + SEALED_CHUNK_LEN);
}

#[test]
fn interrupted_reads_are_retried_without_changing_any_byte() {
    let dek = dek_from(KeyKind::AccountDek, 1, random_key());
    let key = blob_id_key();
    let header = BlobHeader::with_salt(&dek, counting_from(0x60));
    let plaintext = random_bytes(2 * CHUNK_LEN + 9);
    let reference = reference_blob(header, &dek, &key, &plaintext);
    let expected_id = BlobId::from_mac(key.sign(&plaintext));

    let mut sealer = BlobSealer::with_header(header, &dek, &key, Vec::new()).expect("sealer");
    sealer
        .read_from(interrupting(odd_pieces(&plaintext[..])))
        .expect("read");
    let (blob_id, sealed) = sealer.finish().expect("finished");
    assert_eq!(blob_id, expected_id);
    assert!(sealed == reference);

    let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
    keyring.insert(dek).expect("inserted");
    let mut opened = Vec::new();
    open_blob(
        &keyring,
        &blob_id,
        interrupting(odd_pieces(&sealed[..])),
        &mut opened,
    )
    .expect("opened");
    assert!(opened == plaintext);

    let mut resealed = Vec::new();
    reseal_blob(&keyring, &blob_id, interrupting(&sealed[..]), &mut resealed).expect("re-sealed");
    let (reopened, result) = open_stream(&keyring, &blob_id, &resealed);
    result.expect("opened");
    assert!(reopened == plaintext);

    assert_eq!(
        BlobId::compute(&key, interrupting(odd_pieces(&plaintext[..]))).expect("blob id"),
        expected_id
    );
}

#[test]
fn an_input_failing_partway_is_a_typed_io_error() {
    let keyring = account_keyring();
    let key = blob_id_key();
    let plaintext = random_bytes(2 * CHUNK_LEN + 9);
    let (sealed, blob_id) = seal_stream(&keyring, &key, &plaintext);

    let failing_plaintext = FailAfter {
        inner: &plaintext[..],
        remaining: CHUNK_LEN + 5,
    };
    assert!(matches!(
        seal_blob(&keyring, &key, failing_plaintext, io::sink()),
        Err(BlobError::Io(_))
    ));

    for cut in [
        3,
        BLOB_HEADER_LEN + 100,
        BLOB_HEADER_LEN + SEALED_CHUNK_LEN + 1,
    ] {
        let failing_sealed = || FailAfter {
            inner: &sealed[..],
            remaining: cut,
        };
        let mut opened = Vec::new();
        assert!(matches!(
            open_blob(&keyring, &blob_id, failing_sealed(), &mut opened),
            Err(BlobError::Io(_))
        ));
        assert!(opened.len() % CHUNK_LEN == 0 && opened == plaintext[..opened.len()]);
        assert!(matches!(
            reseal_blob(&keyring, &blob_id, failing_sealed(), io::sink()),
            Err(BlobError::Io(_))
        ));
    }

    let failing_plaintext = FailAfter {
        inner: &plaintext[..],
        remaining: 7,
    };
    assert!(BlobId::compute(&key, failing_plaintext).is_err());
}

// Tamper

#[test]
fn a_removed_chunk_fails_where_the_gap_is() {
    let keyring = account_keyring();
    let sealed = FourChunks::new(&keyring);
    for (opening, bytes) in sealed.forms() {
        let chunks = chunk_ranges(bytes);
        for (removed, range) in chunks.iter().enumerate() {
            let damaged = splice(bytes, range.clone(), b"");
            // Without the final chunk, the last full chunk ends the input
            // and is opened as final, which it is not.
            let index = removed.min(chunks.len() - 2) as u64;
            assert_fails_at_chunk(
                &keyring,
                opening,
                &damaged,
                &sealed.plaintext,
                index,
                &format!("chunk {removed} removed"),
            );
        }
    }
}

#[test]
fn a_truncated_value_fails() {
    let keyring = account_keyring();
    let sealed = FourChunks::new(&keyring);
    for (opening, bytes) in sealed.forms() {
        for cut in 0..BLOB_HEADER_LEN {
            let (output, result) = open_as(&keyring, opening, &bytes[..cut]);
            assert!(matches!(
                result,
                Err(BlobError::Integrity(IntegrityError::TruncatedHeader))
            ));
            assert!(output.is_empty());
        }
        assert!(matches!(
            open_as(&keyring, opening, &bytes[..BLOB_HEADER_LEN]).1,
            Err(BlobError::Integrity(IntegrityError::NoChunk))
        ));

        let chunks = chunk_ranges(bytes);
        for (index, range) in chunks.iter().enumerate() {
            for cut in [
                range.start + 1,
                range.start + TAG_LEN - 1,
                range.start + TAG_LEN,
                (range.start + range.end) / 2,
                range.end - 1,
            ] {
                assert_fails_at_chunk(
                    &keyring,
                    opening,
                    &bytes[..cut],
                    &sealed.plaintext,
                    index as u64,
                    &format!("cut at {cut}"),
                );
            }
            if index + 1 < chunks.len() {
                // Cut on a chunk boundary: the full chunk before it now
                // ends the input and is not final.
                assert_fails_at_chunk(
                    &keyring,
                    opening,
                    &bytes[..range.end],
                    &sealed.plaintext,
                    index as u64,
                    "cut on a boundary",
                );
            }
        }
    }
}

#[test]
fn reordered_or_duplicated_chunks_fail_at_the_first_misplaced_one() {
    let keyring = account_keyring();
    let sealed = FourChunks::new(&keyring);
    for (opening, bytes) in sealed.forms() {
        let chunks = chunk_ranges(bytes);
        for first in 0..chunks.len() - 2 {
            let second = first + 1;
            let mut swapped = bytes[..chunks[first].start].to_vec();
            swapped.extend_from_slice(&bytes[chunks[second].clone()]);
            swapped.extend_from_slice(&bytes[chunks[first].clone()]);
            swapped.extend_from_slice(&bytes[chunks[second].end..]);
            assert_fails_at_chunk(
                &keyring,
                opening,
                &swapped,
                &sealed.plaintext,
                first as u64,
                &format!("chunks {first} and {second} swapped"),
            );
        }
        for (repeated, range) in chunks.iter().cloned().enumerate().take(chunks.len() - 1) {
            let duplicated = splice(bytes, range.end..range.end, &bytes[range.clone()]);
            assert_fails_at_chunk(
                &keyring,
                opening,
                &duplicated,
                &sealed.plaintext,
                repeated as u64 + 1,
                &format!("chunk {repeated} duplicated"),
            );
        }
    }
}

#[test]
fn data_after_the_final_chunk_fails() {
    let keyring = account_keyring();
    let sealed = FourChunks::new(&keyring);
    for (opening, bytes) in sealed.forms() {
        let chunks = chunk_ranges(bytes);
        let last = chunks.len() as u64 - 1;
        let final_chunk = &bytes[chunks[last as usize].clone()];
        for extra in [&b"x"[..], final_chunk, &bytes[chunks[0].clone()]] {
            let mut appended = bytes.to_vec();
            appended.extend_from_slice(extra);
            assert_fails_at_chunk(
                &keyring,
                opening,
                &appended,
                &sealed.plaintext,
                last,
                "appended after a short final chunk",
            );
        }
    }

    // A full final chunk followed by anything is read as not final.
    let full = random_bytes(2 * CHUNK_LEN);
    let (blob, blob_id) = seal_stream(&keyring, &blob_id_key(), &full);
    let item = seal_item(&keyring, ITEM_CONTEXT, &full).expect("sealed");
    for (opening, bytes) in [(Opening::Blob(&blob_id), &blob), (Opening::Item, &item)] {
        for extra in [
            &b"x"[..],
            &bytes[BLOB_HEADER_LEN..BLOB_HEADER_LEN + SEALED_CHUNK_LEN],
        ] {
            let mut appended = bytes.clone();
            appended.extend_from_slice(extra);
            assert_fails_at_chunk(
                &keyring,
                opening,
                &appended,
                &full,
                1,
                "appended after a full final chunk",
            );
        }
    }
}

#[test]
fn a_moved_final_flag_fails() {
    let dek = dek_from(KeyKind::AccountDek, 1, random_key());
    let header = BlobHeader::with_salt(&dek, counting_from(0x50));
    let plaintext = random_bytes(2 * CHUNK_LEN + 5);
    let blob_id = BlobId::from_mac(blob_id_key().sign(&plaintext));
    let (first, rest) = plaintext.split_at(CHUNK_LEN);
    let (second, third) = rest.split_at(CHUNK_LEN);
    let mut damaged = Vec::new();
    let mut intact = Vec::new();
    for (opening, binding) in [
        (Opening::Blob(&blob_id), Binding::BlobId(&blob_id)),
        (Opening::Item, Binding::ItemContext(ITEM_CONTEXT)),
    ] {
        let inner = ChunkPosition::Inner;
        let last = ChunkPosition::Final(binding);
        type Chunks<'plaintext, 'binding> = [(&'plaintext [u8], ChunkPosition<'binding>); 3];
        let cases: [(&str, Chunks, u64); 3] = [
            (
                "final flag on the first chunk",
                [(first, last), (second, inner), (third, last)],
                0,
            ),
            (
                "final flag on the second chunk",
                [(first, inner), (second, last), (third, last)],
                1,
            ),
            (
                "no final flag",
                [(first, inner), (second, inner), (third, inner)],
                2,
            ),
        ];
        for (name, chunks, index) in cases {
            damaged.push((opening, name, seal_chunks_at(header, &dek, &chunks), index));
        }
        intact.push((
            opening,
            seal_chunks_at(
                header,
                &dek,
                &[(first, inner), (second, inner), (third, last)],
            ),
        ));
    }
    let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
    keyring.insert(dek).expect("inserted");
    for (opening, sealed) in intact {
        let (opened, result) = open_as(&keyring, opening, &sealed);
        result.expect("the intact value opens");
        assert!(opened == plaintext);
    }
    for (opening, name, sealed, index) in damaged {
        assert_fails_at_chunk(&keyring, opening, &sealed, &plaintext, index, name);
    }
}

#[test]
fn every_flipped_bit_of_a_small_value_fails() {
    let keyring = account_keyring();
    for size in [0, 1, 40] {
        let plaintext = random_bytes(size);
        let (blob, blob_id) = seal_stream(&keyring, &blob_id_key(), &plaintext);
        let item = seal_item(&keyring, ITEM_CONTEXT, &plaintext).expect("sealed");
        for (opening, bytes) in [(Opening::Blob(&blob_id), &blob), (Opening::Item, &item)] {
            for bit in 0..bytes.len() * 8 {
                let mut damaged = bytes.clone();
                damaged[bit / 8] ^= 1 << (bit % 8);
                let (output, result) = open_as(&keyring, opening, &damaged);
                assert!(
                    result.is_err(),
                    "size {size}: flipping bit {bit} still opens"
                );
                assert!(
                    output.is_empty(),
                    "size {size}: bit {bit} let plaintext out"
                );
            }
        }
    }
}

#[test]
fn a_flipped_bit_in_any_chunk_fails_at_that_chunk() {
    let keyring = account_keyring();
    let sealed = FourChunks::new(&keyring);
    for (opening, bytes) in sealed.forms() {
        for (index, range) in chunk_ranges(bytes).into_iter().enumerate() {
            let length = range.len();
            let mut positions: Vec<usize> = (0..length).step_by(4099).collect();
            positions.extend(length.saturating_sub(2 * TAG_LEN)..length);
            for offset in positions {
                for bit in [0, 3, 7] {
                    let mut damaged = bytes.to_vec();
                    damaged[range.start + offset] ^= 1 << bit;
                    assert_fails_at_chunk(
                        &keyring,
                        opening,
                        &damaged,
                        &sealed.plaintext,
                        index as u64,
                        &format!("chunk {index}, byte {offset}, bit {bit}"),
                    );
                }
            }
        }
    }
}

#[test]
fn a_damaged_header_fails() {
    let keyring = account_keyring();
    let sealed = FourChunks::new(&keyring);
    for (opening, bytes) in sealed.forms() {
        for bit in 0..BLOB_HEADER_LEN * 8 {
            let mut damaged = bytes.to_vec();
            damaged[bit / 8] ^= 1 << (bit % 8);
            let (output, result) = open_as(&keyring, opening, &damaged);
            assert!(output.is_empty(), "header bit {bit} let plaintext out");
            assert!(result.is_err(), "header bit {bit} still opens");
        }
        // Damage to the salt reaches no field a parser checks: the chunks
        // refuse it.
        for byte in BLOB_HEADER_LEN - BLOB_SALT_LEN..BLOB_HEADER_LEN {
            let mut damaged = bytes.to_vec();
            damaged[byte] ^= 0x80;
            assert_fails_at_chunk(
                &keyring,
                opening,
                &damaged,
                &sealed.plaintext,
                0,
                &format!("salt byte {byte}"),
            );
        }
    }
}

// Splice and substitution

#[test]
fn a_chunk_from_another_value_under_the_same_dek_fails() {
    let keyring = account_keyring();
    let first = FourChunks::new(&keyring);
    let second = FourChunks::new(&keyring);
    for ((opening, bytes_a), (_, bytes_b)) in second.forms().into_iter().zip(first.forms()) {
        let chunks = chunk_ranges(bytes_a);
        for (index, range) in chunks.iter().enumerate() {
            let spliced = splice(bytes_a, range.clone(), &bytes_b[range.clone()]);
            assert_fails_at_chunk(
                &keyring,
                opening,
                &spliced,
                &second.plaintext,
                index as u64,
                &format!("chunk {index} of another value"),
            );
        }
        let mut other_header = bytes_b[..BLOB_HEADER_LEN].to_vec();
        other_header.extend_from_slice(&bytes_a[BLOB_HEADER_LEN..]);
        assert_fails_at_chunk(
            &keyring,
            opening,
            &other_header,
            &second.plaintext,
            0,
            "another value's header",
        );
    }
}

#[test]
fn a_blob_stored_under_another_blob_id_fails_at_its_final_chunk() {
    let keyring = account_keyring();
    let key = blob_id_key();
    let expected = FourChunks::new(&keyring);
    let substitute_plaintext = random_bytes(3 * CHUNK_LEN + 100);
    let (substitute, _) = seal_stream(&keyring, &key, &substitute_plaintext);
    assert_fails_at_chunk(
        &keyring,
        Opening::Blob(&expected.blob_id),
        &substitute,
        &substitute_plaintext,
        3,
        "blob X replaced by blob Y",
    );

    let (short, short_id) = seal_stream(&keyring, &key, b"one chunk");
    let (other_short, _) = seal_stream(&keyring, &key, b"another chunk");
    let (output, result) = open_stream(&keyring, &short_id, &other_short);
    assert!(matches!(
        result,
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
    ));
    assert!(output.is_empty());

    // A blob never opens as an item, nor an item as a blob, even when the
    // context is the id's bytes.
    let id_bytes = *short_id.mac();
    assert!(matches!(
        open_item(&keyring, &id_bytes, &short),
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
    ));
    let item = seal_item(&keyring, &id_bytes, b"one chunk").expect("sealed");
    assert!(matches!(
        open_stream(&keyring, &short_id, &item).1,
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
    ));
}

#[test]
fn an_item_moved_to_another_record_fails() {
    let keyring = account_keyring();
    let sealed = FourChunks::new(&keyring);
    for context in [
        &b""[..],
        b"account 7, message 43, subject",
        b"account 7, message 42, subjec",
    ] {
        assert!(matches!(
            open_item(&keyring, context, &sealed.item),
            Err(BlobError::Integrity(IntegrityError::Chunk { index: 3 }))
        ));
    }
    let empty_context = seal_item(&keyring, b"", b"value").expect("sealed");
    assert_eq!(
        open_item(&keyring, b"", &empty_context).expect("opened"),
        b"value"
    );
}

#[test]
fn a_blob_of_another_owner_at_the_same_generation_fails() {
    let first_account = account_keyring();
    let second_account = account_keyring();
    let sealed = FourChunks::new(&first_account);
    for (opening, bytes) in sealed.forms() {
        assert_fails_at_chunk(
            &second_account,
            opening,
            bytes,
            &sealed.plaintext,
            0,
            "another account's keyring",
        );
    }
}

// Header

fn with_header_byte(sealed: &[u8], offset: usize, value: u8) -> Vec<u8> {
    let mut changed = sealed.to_vec();
    changed[offset] = value;
    changed
}

/// Every way of opening `sealed` fails with an error matching `expected`
/// whose message contains `named`.
fn assert_header_refused(
    keyring: &Keyring,
    blob_id: &BlobId,
    sealed: &[u8],
    expected: impl Fn(&BlobError) -> bool,
    named: &str,
    case: &str,
) {
    let results = [
        ("item", open_item(keyring, ITEM_CONTEXT, sealed).map(drop)),
        ("stream", open_stream(keyring, blob_id, sealed).1.map(drop)),
        (
            "re-seal",
            reseal_blob(keyring, blob_id, sealed, io::sink()).map(drop),
        ),
    ];
    for (opener, result) in results {
        let Err(error) = result else {
            panic!("{case}: the {opener} opener accepted it");
        };
        assert!(
            expected(&error),
            "{case}: the {opener} opener failed with {error:?}"
        );
        assert!(
            error.to_string().contains(named),
            "{case}: `{error}` does not name {named}"
        );
    }
}

#[test]
fn an_unknown_version_or_algorithm_is_refused_by_name() {
    let keyring = account_keyring();
    let (sealed, blob_id) = seal_stream(&keyring, &blob_id_key(), b"header cases");
    for version in [0u8, 2, 255] {
        let changed = with_header_byte(&sealed, 0, version);
        assert!(
            matches!(BlobHeader::parse(&changed), Err(BlobError::UnknownVersion(found)) if found == version)
        );
        assert_header_refused(
            &keyring,
            &blob_id,
            &changed,
            |error| matches!(error, BlobError::UnknownVersion(found) if *found == version),
            &format!("version {version}"),
            "version",
        );
    }
    let known_elsewhere = SealAlgorithm::ALL
        .iter()
        .map(|algorithm| algorithm.code())
        .filter(|&code| code != SealAlgorithm::Aes256Gcm.code());
    for algorithm in known_elsewhere.chain([0u8, 3, 255]) {
        let changed = with_header_byte(&sealed, 1, algorithm);
        assert_header_refused(
            &keyring,
            &blob_id,
            &changed,
            |error| matches!(error, BlobError::UnknownAlgorithm(found) if *found == algorithm),
            &format!("algorithm {algorithm}"),
            "algorithm",
        );
    }
}

#[test]
fn a_kind_the_keyring_does_not_hold_is_refused_by_name() {
    let keyring = account_keyring();
    let (sealed, blob_id) = seal_stream(&keyring, &blob_id_key(), b"header cases");
    for kind in KeyKind::ALL
        .iter()
        .copied()
        .filter(|&kind| kind != KeyKind::AccountDek)
    {
        let changed = with_header_byte(&sealed, 2, kind.code());
        assert_header_refused(
            &keyring,
            &blob_id,
            &changed,
            |error| {
                matches!(
                    error,
                    BlobError::Key(CryptoError::KeyringKind { keyring: KeyKind::AccountDek, found }) if *found == kind
                )
            },
            &kind.to_string(),
            "kind",
        );
    }
    let unknown_codes =
        (0..=u8::MAX).filter(|&code| KeyKind::ALL.iter().all(|kind| kind.code() != code));
    for code in unknown_codes {
        let changed = with_header_byte(&sealed, 2, code);
        assert_header_refused(
            &keyring,
            &blob_id,
            &changed,
            |error| matches!(error, BlobError::UnknownKind(found) if *found == code),
            &format!("kind {code}"),
            "unknown kind",
        );
    }
}

#[test]
fn a_generation_the_keyring_does_not_hold_is_refused_by_name() {
    let keyring = keyring_of(KeyKind::AccountDek, &[(1, random_key()), (2, random_key())]);
    let (sealed, blob_id) = seal_stream(&keyring, &blob_id_key(), b"header cases");
    assert_eq!(
        BlobHeader::parse(&sealed).expect("header").key_generation(),
        generation(2)
    );
    for absent in [0u32, 3, 0x01_0002, 0xff_ffff] {
        let mut changed = sealed.clone();
        changed[3..6].copy_from_slice(&absent.to_be_bytes()[1..]);
        assert_eq!(
            BlobHeader::parse(&changed)
                .expect("header")
                .key_generation(),
            generation(absent)
        );
        assert_header_refused(
            &keyring,
            &blob_id,
            &changed,
            |error| {
                matches!(
                    error,
                    BlobError::Key(CryptoError::GenerationNotInKeyring { generation: found, .. }) if found.get() == absent
                )
            },
            &format!("generation {absent}"),
            "generation",
        );
    }
}

// Rotation

#[test]
fn rotation_keeps_old_blobs_open_and_reseal_keeps_the_blob_id() {
    let first_key = random_key();
    let second_key = random_key();
    let key = blob_id_key();
    let before = keyring_of(KeyKind::AccountDek, &[(1, first_key)]);
    let plaintext = random_bytes(2 * CHUNK_LEN + 17);
    let (sealed, blob_id) = seal_stream(&before, &key, &plaintext);
    let item = seal_item(&before, ITEM_CONTEXT, b"small value").expect("sealed");
    assert_eq!(
        BlobHeader::parse(&sealed).expect("header").key_generation(),
        generation(1)
    );

    let mut during = keyring_of(KeyKind::AccountDek, &[(1, first_key), (2, second_key)]);
    assert_eq!(during.newest_generation(), Some(generation(2)));
    let (opened, result) = open_stream(&during, &blob_id, &sealed);
    result.expect("still opens");
    assert!(opened == plaintext);
    assert_eq!(
        open_item(&during, ITEM_CONTEXT, &item).expect("still opens"),
        b"small value"
    );

    let (fresh, _) = seal_stream(&during, &key, b"new mail");
    assert_eq!(
        BlobHeader::parse(&fresh).expect("header").key_generation(),
        generation(2)
    );
    let fresh_item = seal_item(&during, ITEM_CONTEXT, b"new value").expect("sealed");
    assert_eq!(
        BlobHeader::parse(&fresh_item)
            .expect("header")
            .key_generation(),
        generation(2)
    );

    let mut resealed = Vec::new();
    let header =
        reseal_blob(&during, &blob_id, odd_pieces(&sealed[..]), &mut resealed).expect("re-sealed");
    assert_eq!(header.key_generation(), generation(2));
    assert_eq!(BlobHeader::parse(&resealed).expect("header"), header);
    assert_eq!(resealed.len(), sealed.len());
    assert_ne!(resealed[BLOB_HEADER_LEN..], sealed[BLOB_HEADER_LEN..]);
    let (opened, result) = open_stream(&during, &blob_id, &resealed);
    result.expect("the re-sealed blob opens under the same id");
    assert!(opened == plaintext);
    assert_eq!(
        BlobId::compute(&key, &opened[..]).expect("blob id"),
        blob_id
    );

    during.retire(generation(1)).expect("retired");
    assert!(matches!(
        during.retire(generation(1)),
        Err(CryptoError::GenerationNotInKeyring { generation: found, .. }) if found == generation(1)
    ));
    assert_eq!(during.generations().collect::<Vec<_>>(), [generation(2)]);
    assert!(matches!(
        open_stream(&during, &blob_id, &sealed).1,
        Err(BlobError::Key(CryptoError::GenerationNotInKeyring { generation: found, .. })) if found == generation(1)
    ));
    let (opened, result) = open_stream(&during, &blob_id, &resealed);
    result.expect("opens after retirement");
    assert!(opened == plaintext);
}

#[test]
fn a_reseal_of_a_damaged_blob_fails_at_the_damaged_chunk() {
    let keyring = keyring_of(KeyKind::AccountDek, &[(1, random_key()), (2, random_key())]);
    let sealed = FourChunks::new(&keyring);
    let mut damaged = sealed.blob.clone();
    let third = chunk_ranges(&damaged)[2].clone();
    damaged[third.start + 5] ^= 1;
    assert!(matches!(
        reseal_blob(&keyring, &sealed.blob_id, &damaged[..], io::sink()),
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 2 }))
    ));
    let other_id = BlobId::from_mac(blob_id_key().sign(b"other"));
    assert!(matches!(
        reseal_blob(&keyring, &other_id, &sealed.blob[..], io::sink()),
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 3 }))
    ));
}

// Keyring

#[test]
fn a_keyring_holds_one_kind_of_dek_and_each_generation_once() {
    assert!(matches!(
        Keyring::new(KeyKind::BlobIdKey),
        Err(CryptoError::NotADek(KeyKind::BlobIdKey))
    ));
    let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
    assert_eq!(keyring.kind(), KeyKind::AccountDek);
    assert_eq!(keyring.newest_generation(), None);
    assert!(matches!(
        seal_item(&keyring, ITEM_CONTEXT, b"value"),
        Err(BlobError::Key(CryptoError::EmptyKeyring(
            KeyKind::AccountDek
        )))
    ));
    assert!(matches!(
        seal_blob(&keyring, &blob_id_key(), &b"value"[..], io::sink()),
        Err(BlobError::Key(CryptoError::EmptyKeyring(
            KeyKind::AccountDek
        )))
    ));
    for kind in KeyKind::ALL
        .iter()
        .copied()
        .filter(|&kind| kind.is_dek() && kind != KeyKind::AccountDek)
    {
        assert!(matches!(
            keyring.insert(dek_from(kind, 1, random_key())),
            Err(CryptoError::KeyringKind { keyring: KeyKind::AccountDek, found }) if found == kind
        ));
    }
    keyring
        .insert(dek_from(KeyKind::AccountDek, 3, random_key()))
        .expect("inserted");
    keyring
        .insert(dek_from(KeyKind::AccountDek, 1, random_key()))
        .expect("inserted");
    assert!(matches!(
        keyring.insert(dek_from(KeyKind::AccountDek, 3, random_key())),
        Err(CryptoError::GenerationAlreadyInKeyring { generation: found, .. }) if found == generation(3)
    ));
    assert_eq!(
        keyring.generations().collect::<Vec<_>>(),
        [generation(1), generation(3)]
    );
    assert_eq!(keyring.newest_generation(), Some(generation(3)));
    let sealed = seal_item(&keyring, ITEM_CONTEXT, b"value").expect("sealed");
    assert_eq!(
        BlobHeader::parse(&sealed).expect("header").key_generation(),
        generation(3)
    );
}

#[test]
fn the_newest_generation_cannot_be_retired() {
    let mut keyring = keyring_of(KeyKind::AccountDek, &[(1, random_key()), (2, random_key())]);
    let error = keyring.retire(generation(2)).expect_err("refused");
    assert!(
        matches!(error, CryptoError::RetiringNewestGeneration { kind: KeyKind::AccountDek, generation: found } if found == generation(2)),
        "{error:?}"
    );
    assert!(error.to_string().contains("generation 2"), "{error}");
    assert_eq!(keyring.newest_generation(), Some(generation(2)));
    keyring
        .retire(generation(1))
        .expect("an older one is retired");
    assert!(matches!(
        keyring.retire(generation(2)),
        Err(CryptoError::RetiringNewestGeneration { .. })
    ));
    let sealed = seal_item(&keyring, ITEM_CONTEXT, b"value").expect("sealed");
    assert_eq!(
        BlobHeader::parse(&sealed).expect("header").key_generation(),
        generation(2)
    );
}

#[test]
fn server_and_shadow_keyrings_seal_under_their_own_kind() {
    for kind in KeyKind::ALL.iter().copied().filter(|kind| kind.is_dek()) {
        let keyring = keyring_of(kind, &[(1, random_key())]);
        let sealed = seal_item(&keyring, ITEM_CONTEXT, b"value").expect("sealed");
        assert_eq!(BlobHeader::parse(&sealed).expect("header").key_kind(), kind);
        assert_eq!(
            open_item(&keyring, ITEM_CONTEXT, &sealed).expect("opened"),
            b"value"
        );
    }
}

// Blob ids

#[test]
fn blob_ids_depend_on_the_plaintext_and_the_key_only() {
    let first_account = blob_id_key();
    let second_account = blob_id_key();
    let keyring = account_keyring();
    let plaintext = random_bytes(CHUNK_LEN + 3);
    let (_, first) = seal_stream(&keyring, &first_account, &plaintext);
    let (_, second) = seal_stream(&keyring, &second_account, &plaintext);
    assert_ne!(first, second);
    let (_, again) = seal_stream(&keyring, &first_account, &plaintext);
    assert_eq!(first, again);
    assert_eq!(
        BlobId::compute(&first_account, odd_pieces(&plaintext[..])).expect("blob id"),
        first
    );
    assert_eq!(BlobId::from_mac(first_account.sign(&plaintext)), first);
    let mut other = plaintext.clone();
    other[0] ^= 1;
    assert_ne!(
        BlobId::compute(&first_account, &other[..]).expect("blob id"),
        first
    );
}

#[test]
fn a_blob_id_renders_and_parses_its_one_form() {
    for _ in 0..64 {
        let mut mac = [0u8; MAC_TAG_LEN];
        rand::fill(&mut mac).expect("random");
        let id = BlobId::from_mac(mac);
        let text = id.to_string();
        assert_eq!(text.len(), BLOB_ID_LEN);
        assert!(
            text.bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        );
        assert_eq!(text.parse::<BlobId>(), Ok(id));
        assert_eq!(format!("{id:?}"), format!("BlobId({text})"));
    }
    assert_eq!(BLOB_ID_LEN, 52);
}

#[test]
fn malformed_blob_id_text_is_refused() {
    let valid = BlobId::from_mac(counting_from(0x40)).to_string();
    for length in [0, BLOB_ID_LEN - 1, BLOB_ID_LEN + 1] {
        let text: String = valid.chars().cycle().take(length).collect();
        assert_eq!(
            text.parse::<BlobId>(),
            Err(BlobIdError::Length {
                expected: BLOB_ID_LEN,
                found: length
            })
        );
    }
    for (position, character) in [
        (0, 'A'),
        (10, '0'),
        (20, '1'),
        (30, '8'),
        (40, '9'),
        (51, '='),
        (5, ' '),
    ] {
        let mut text = valid.clone().into_bytes();
        text[position] = character as u8;
        let text = String::from_utf8(text).expect("ASCII");
        assert_eq!(
            text.parse::<BlobId>(),
            Err(BlobIdError::Character { position }),
            "{character}"
        );
    }
    let non_ascii = format!("{}\u{e9}", &valid[..BLOB_ID_LEN - 2]);
    assert_eq!(
        non_ascii.parse::<BlobId>(),
        Err(BlobIdError::Character {
            position: BLOB_ID_LEN - 2
        })
    );
    let uppercase = valid.to_uppercase();
    assert_eq!(
        uppercase.parse::<BlobId>(),
        Err(BlobIdError::Character { position: 0 })
    );

    // The last character carries the MAC's last bit and four zero bits:
    // of the 32 letters, only the two with those bits clear parse.
    let parsed_last: Vec<char> = "abcdefghijklmnopqrstuvwxyz234567"
        .chars()
        .filter(|&last| {
            format!("{}{last}", &valid[..BLOB_ID_LEN - 1])
                .parse::<BlobId>()
                .is_ok()
        })
        .collect();
    assert_eq!(parsed_last, ['a', 'q']);
    let mut padded = valid[..BLOB_ID_LEN - 1].to_string();
    padded.push('b');
    assert_eq!(padded.parse::<BlobId>(), Err(BlobIdError::Padding));
}

#[test]
fn the_incremental_mac_equals_the_one_shot_mac() {
    let key = blob_id_key();
    let data = random_bytes(10_000);
    for piece in [1, 7, 64, 4096, 10_000] {
        let mut mac = key.incremental();
        data.chunks(piece).for_each(|chunk| mac.update(chunk));
        assert_eq!(mac.finish(), key.sign(&data), "pieces of {piece}");
    }
    assert_eq!(key.incremental().finish(), key.sign(b""));
}

// Errors and Debug output

#[test]
fn errors_and_debug_output_carry_no_plaintext() {
    let keyring = account_keyring();
    let marker = b"PLAINTEXT-MARKER-1234";
    let sealed = seal_item(&keyring, ITEM_CONTEXT, marker).expect("sealed");
    let header = BlobHeader::parse(&sealed).expect("header");
    assert_eq!(
        format!("{header:?}"),
        "BlobHeader { format_version: 1, algorithm: Aes256Gcm, key_kind: AccountDek, key_generation: KeyGeneration(1), .. }"
    );
    let mut damaged = sealed.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let error = open_item(&keyring, ITEM_CONTEXT, &damaged).expect_err("damaged");
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains("PLAINTEXT"), "{rendered}");
        assert!(
            rendered.contains("chunk 0") || rendered.contains("index: 0"),
            "{rendered}"
        );
    }
}

// Known answers

const KAT_SALT_START: u8 = 0x80;
const KAT_GENERATION: u32 = 3;
const KAT_ITEM_CONTEXT: &[u8] = b"kat item context";

fn kat_dek() -> Dek {
    dek_from(KeyKind::AccountDek, KAT_GENERATION, kat_dek_bytes())
}

fn kat_blob_id_key() -> MacKey {
    MacKey::new(&counting_from(0x40))
}

/// The blob of `plaintext` under the known-answer DEK, salt and blob-id
/// key, checked equal across the stream sealer and the reference form.
fn kat_blob(plaintext: &[u8]) -> Vec<u8> {
    let dek = kat_dek();
    let key = kat_blob_id_key();
    let header = BlobHeader::with_salt(&dek, counting_from(KAT_SALT_START));
    let reference = reference_blob(header, &dek, &key, plaintext);
    let mut sealer = BlobSealer::with_header(header, &dek, &key, Vec::new()).expect("sealer");
    sealer.read_from(plaintext).expect("read");
    let (_, streamed) = sealer.finish().expect("finished");
    assert!(
        streamed == reference,
        "the stream sealer and the reference disagree"
    );
    reference
}

#[test]
fn the_algorithm_codes_are_fixed() {
    let codes = [
        (SealAlgorithm::Aes256GcmSiv, 1u8),
        (SealAlgorithm::Aes256Gcm, 2),
    ];
    assert_eq!(
        codes.iter().map(|row| row.0).collect::<Vec<_>>(),
        SealAlgorithm::ALL
    );
    for (algorithm, code) in codes {
        assert_eq!(algorithm.code(), code, "{algorithm:?}");
    }
}

#[test]
fn a_fixed_dek_salt_and_plaintext_seal_to_known_bytes() {
    assert_eq!(
        hex(&kat_blob(b"known answer plaintext")),
        "010204000003808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
         27246c1ac52c41d454648ea58ea5c72b16988b26193d15b12d2df3f9c1de549a8824ccf0cd7c"
    );
    assert_eq!(
        hex(&kat_blob(b"")),
        "010204000003808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
         766d3b3203606ba7f1c0eba80b9a9d22"
    );
    let dek = kat_dek();
    let header = BlobHeader::with_salt(&dek, counting_from(KAT_SALT_START));
    let item = seal_in_memory(
        header,
        &dek,
        Binding::ItemContext(KAT_ITEM_CONTEXT),
        b"known answer plaintext",
    )
    .expect("sealed");
    assert_eq!(
        hex(&item),
        "010204000003808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
         27246c1ac52c41d454648ea58ea5c72b16988b26193d180cba11bf3ab416c0180db7046bbd89"
    );
    let two_chunks = kat_blob(&pattern(CHUNK_LEN + 3));
    assert_eq!(two_chunks.len(), 65_609);
    assert_eq!(
        hex(digest(&SHA256, &two_chunks).as_ref()),
        "c5b78a1ef6f8b17bd157206cfe276b8b22e338fc3050cea242b75e41b4e186cf"
    );
    assert_eq!(
        hex(&two_chunks[two_chunks.len() - 3 - TAG_LEN..]),
        "095c2594070e9474478515369402d1f13a5be3"
    );
}

#[test]
fn a_fixed_blob_id_key_and_plaintext_give_a_known_id() {
    let id = BlobId::compute(&kat_blob_id_key(), &b"known answer plaintext"[..]).expect("blob id");
    assert_eq!(
        id.to_string(),
        "nwaadbqfgy6j2bthyi42mtetqmq2zqkojrl4kguqqfaz7wklsmda"
    );
}

#[test]
fn the_checked_in_sealed_blob_keeps_opening() {
    let fixture = unhex(include_str!("../tests/fixtures/sealed-blob-v1.hex").trim());
    let header = BlobHeader::parse(&fixture).expect("header");
    assert_eq!(header.format_version(), 1);
    assert_eq!(header.algorithm(), SealAlgorithm::Aes256Gcm);
    assert_eq!(header.key_kind(), KeyKind::AccountDek);
    assert_eq!(header.key_generation(), generation(KAT_GENERATION));

    let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
    keyring.insert(kat_dek()).expect("inserted");
    let blob_id: BlobId = "iexk3gxz6abz2os23qfnp5wzz3f2z2gz3zjfar3kegkepsbulswa"
        .parse()
        .expect("blob id");
    let expected = pattern(CHUNK_LEN + 100);
    let (opened, result) = open_stream(&keyring, &blob_id, &fixture);
    result.expect("the fixture opens");
    assert!(opened == expected);
    assert_eq!(
        BlobId::compute(&kat_blob_id_key(), &opened[..]).expect("blob id"),
        blob_id
    );
}

// Queue blobs (story 1.15)

fn server_keyring() -> Keyring {
    keyring_of(KeyKind::ServerDek, &[(1, random_key())])
}

fn open_queue_stream(
    keyring: &Keyring,
    id: &QueueBlobId,
    sealed: &[u8],
) -> (Vec<u8>, Result<u64, BlobError>) {
    let mut output = Vec::new();
    let result = open_queue_blob(keyring, id, sealed, &mut output);
    (output, result)
}

#[test]
fn every_size_round_trips_as_a_queue_blob_under_its_given_id() {
    let keyring = server_keyring();
    for size in SIZES {
        let plaintext = random_bytes(size);
        let id = new_queue_blob_id().expect("queue blob id");

        let mut sealed = Vec::new();
        let length = seal_queue_blob(&keyring, id, &plaintext[..], &mut sealed).expect("sealed");
        assert_eq!(length, size as u64);
        assert_eq!(sealed.len(), sealed_len(size), "size {size}");
        assert_eq!(
            BlobHeader::parse(&sealed).expect("header").key_kind(),
            KeyKind::ServerDek
        );
        let (opened, result) = open_queue_stream(&keyring, &id, &sealed);
        assert_eq!(result.expect("opened"), size as u64);
        assert!(opened == plaintext, "size {size}: read path");

        let mut sealer = QueueBlobSealer::new(&keyring, id, Vec::new()).expect("sealer");
        for piece in plaintext.chunks(4093) {
            sealer.write_all(piece).expect("written");
        }
        let written = sealer.finish().expect("finished");
        assert_eq!(written.len(), sealed_len(size), "size {size}");
        let (opened, result) = open_queue_stream(&keyring, &id, &written);
        result.expect("opened");
        assert!(opened == plaintext, "size {size}: write path");
    }
}

#[test]
fn both_queue_sealer_paths_write_the_reference_bytes() {
    let dek = dek_from(KeyKind::ServerDek, 2, random_key());
    let id = new_queue_blob_id().expect("queue blob id");
    for size in SIZES {
        let plaintext = random_bytes(size);
        let header = BlobHeader::with_salt(&dek, random_key());
        let reference =
            seal_in_memory(header, &dek, Binding::QueueBlobId(&id), &plaintext).expect("sealed");

        let mut sealer =
            QueueBlobSealer::with_header(header, &dek, id, Vec::new()).expect("sealer");
        sealer.read_from(odd_pieces(&plaintext[..])).expect("read");
        assert!(
            sealer.finish().expect("finished") == reference,
            "size {size}: read path"
        );

        let mut sealer =
            QueueBlobSealer::with_header(header, &dek, id, Vec::new()).expect("sealer");
        for piece in plaintext.chunks(7919) {
            sealer.write_all(piece).expect("written");
        }
        assert!(
            sealer.finish().expect("finished") == reference,
            "size {size}: write path"
        );
    }
}

#[test]
fn a_queue_blob_opens_only_under_its_own_id() {
    let keyring = server_keyring();
    let plaintext = random_bytes(3 * CHUNK_LEN + 100);
    let id = new_queue_blob_id().expect("queue blob id");
    let mut sealed = Vec::new();
    seal_queue_blob(&keyring, id, &plaintext[..], &mut sealed).expect("sealed");

    let other = new_queue_blob_id().expect("queue blob id");
    assert_ne!(other, id, "two draws give two ids");
    let (opened, result) = open_queue_stream(&keyring, &other, &sealed);
    assert!(matches!(
        result,
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 3 }))
    ));
    assert!(
        opened == plaintext[..3 * CHUNK_LEN],
        "only the inner chunks"
    );

    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(matches!(
        open_queue_stream(&keyring, &id, &flipped).1,
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 3 }))
    ));
}

#[test]
fn a_queue_blob_never_opens_as_a_blob_or_an_item_nor_they_as_one() {
    let keyring = server_keyring();
    let key = blob_id_key();
    let (blob, blob_id) = seal_stream(&keyring, &key, b"one chunk");
    let same_bytes = QueueBlobId::from_bytes(*blob_id.mac());
    let mut queue_blob = Vec::new();
    seal_queue_blob(&keyring, same_bytes, &b"one chunk"[..], &mut queue_blob).expect("sealed");

    let integrity = |result: Result<u64, BlobError>| {
        matches!(
            result,
            Err(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
        )
    };
    assert!(integrity(open_queue_stream(&keyring, &same_bytes, &blob).1));
    assert!(integrity(open_stream(&keyring, &blob_id, &queue_blob).1));
    assert!(matches!(
        open_item(&keyring, same_bytes.as_bytes(), &queue_blob),
        Err(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
    ));
    let item = seal_item(&keyring, same_bytes.as_bytes(), b"one chunk").expect("sealed");
    assert!(integrity(open_queue_stream(&keyring, &same_bytes, &item).1));
}

#[test]
fn queue_blobs_refuse_a_keyring_of_any_dek_but_the_server_dek() {
    let id = new_queue_blob_id().expect("queue blob id");
    let mut sealed = Vec::new();
    seal_queue_blob(&server_keyring(), id, &b"queued"[..], &mut sealed).expect("sealed");
    let refused = |result: Result<u64, BlobError>, kind: KeyKind| {
        matches!(
            result,
            Err(BlobError::Key(CryptoError::KeyringKind { keyring: KeyKind::ServerDek, found })) if found == kind
        )
    };
    let mut other_dek_kinds = 0;
    for kind in KeyKind::ALL
        .iter()
        .copied()
        .filter(|&kind| kind != KeyKind::ServerDek)
    {
        let Ok(keyring) = Keyring::new(kind) else {
            continue;
        };
        other_dek_kinds += 1;
        assert!(
            matches!(
                QueueBlobSealer::new(&keyring, id, Vec::new()),
                Err(BlobError::Key(CryptoError::KeyringKind { keyring: KeyKind::ServerDek, found })) if found == kind
            ),
            "{kind}"
        );
        assert!(
            refused(
                seal_queue_blob(&keyring, id, &b"queued"[..], Vec::new()),
                kind
            ),
            "{kind}"
        );
        assert!(
            refused(open_queue_stream(&keyring, &id, &sealed).1, kind),
            "{kind}"
        );
    }
    assert!(other_dek_kinds > 0, "some other kind of DEK exists");
}

#[test]
fn a_queue_sealer_refuses_every_call_after_an_output_error() {
    let keyring = server_keyring();
    let plaintext = random_bytes(CHUNK_LEN + 1);
    let id = new_queue_blob_id().expect("queue blob id");
    let mut output = FlakyWriter::failing_on(2);
    let mut sealer = QueueBlobSealer::new(&keyring, id, &mut output).expect("sealer");
    assert!(matches!(
        sealer.read_from(&plaintext[..]),
        Err(BlobError::Io(_))
    ));
    assert!(matches!(
        sealer.read_from(&plaintext[..]),
        Err(BlobError::SealerPoisoned)
    ));
    assert!(is_poisoned(
        &sealer.write_all(b"more").expect_err("refused")
    ));
    assert!(is_poisoned(&sealer.flush().expect_err("refused")));
    assert!(matches!(sealer.finish(), Err(BlobError::SealerPoisoned)));
    assert_eq!(output.accepted.len(), BLOB_HEADER_LEN);
}

#[test]
fn a_fixed_server_dek_salt_and_queue_blob_id_seal_to_known_bytes() {
    let id = QueueBlobId::from_bytes(counting_from(0x60));
    assert_eq!(
        id.to_string(),
        "mbqwey3emvtgo2djnjvwy3lon5yhc4ttor2xm53ypf5hw7d5pz7q"
    );
    let dek = dek_from(KeyKind::ServerDek, KAT_GENERATION, kat_dek_bytes());
    let header = BlobHeader::with_salt(&dek, counting_from(KAT_SALT_START));
    let reference = seal_in_memory(
        header,
        &dek,
        Binding::QueueBlobId(&id),
        b"known answer plaintext",
    )
    .expect("sealed");
    let mut sealer = QueueBlobSealer::with_header(header, &dek, id, Vec::new()).expect("sealer");
    sealer
        .read_from(&b"known answer plaintext"[..])
        .expect("read");
    assert!(sealer.finish().expect("finished") == reference);
    assert_eq!(
        hex(&reference),
        "010201000003808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
         27246c1ac52c41d454648ea58ea5c72b16988b26193d0ae455e49c289c15bef5bee9e4594c37"
    );
}

/// What a [`BlobReader`] gives from `position` on, chunk after chunk.
fn read_from(
    reader: &mut BlobReader<Cursor<Vec<u8>>>,
    mut position: u64,
) -> Result<Vec<u8>, BlobError> {
    let mut read = Vec::new();
    loop {
        let piece = reader.at(position)?;
        if piece.is_empty() {
            return Ok(read);
        }
        read.extend_from_slice(piece);
        position += piece.len() as u64;
    }
}

#[test]
fn a_blob_is_read_from_any_place() {
    let (keyring, id_key) = (account_keyring(), blob_id_key());
    for size in SIZES {
        let plaintext = pattern(size);
        let mut sealed = Vec::new();
        let id = seal_blob(&keyring, &id_key, &plaintext[..], &mut sealed).expect("sealed");
        let sealed = Cursor::new(sealed);
        let mut reader = BlobReader::new(&keyring, id, size as u64, sealed).expect("a header");
        // Backwards too: no chunk needs the one before it.
        let places = [
            0,
            1,
            CHUNK_LEN - 1,
            CHUNK_LEN,
            CHUNK_LEN + 1,
            size.saturating_sub(1),
            size,
            size + 1,
            size + 9 * CHUNK_LEN,
        ];
        for place in places.into_iter().chain(places.into_iter().rev()) {
            let expected = plaintext.get(place..).unwrap_or_default();
            let read = read_from(&mut reader, place as u64).expect("read");
            assert!(read == expected, "{size} from {place}");
        }
    }
}

#[test]
fn a_reader_gives_nothing_of_a_damaged_chunk_and_the_others_whole() {
    let (keyring, id_key) = (account_keyring(), blob_id_key());
    let plaintext = pattern(3 * CHUNK_LEN);
    let mut sealed = Vec::new();
    let id = seal_blob(&keyring, &id_key, &plaintext[..], &mut sealed).expect("sealed");
    let is_damaged_at = |result: Result<&[u8], BlobError>, chunk: u64| {
        matches!(
            result,
            Err(BlobError::Integrity(IntegrityError::Chunk { index })) if index == chunk
        )
    };

    let len = plaintext.len() as u64;
    let open = |id, len, sealed| BlobReader::new(&keyring, id, len, Cursor::new(sealed));

    let mut damaged = sealed.clone();
    damaged[BLOB_HEADER_LEN + SEALED_CHUNK_LEN + 7] ^= 1;
    let mut reader = open(id, len, damaged).expect("a header");
    let chunk = CHUNK_LEN as u64;
    assert_eq!(reader.at(0).expect("whole"), &plaintext[..CHUNK_LEN]);
    // Asked twice: what it left in the buffer is not taken for a chunk.
    assert!(is_damaged_at(reader.at(chunk), 1));
    assert!(is_damaged_at(reader.at(chunk), 1));
    let last = reader.at(2 * chunk).expect("whole");
    assert_eq!(last, &plaintext[2 * CHUNK_LEN..]);

    // One that lost its end, in the middle of a tag or after a chunk.
    for left in [2 * SEALED_CHUNK_LEN, SEALED_CHUNK_LEN + 3, 0] {
        let short = sealed[..BLOB_HEADER_LEN + left].to_vec();
        assert!(matches!(
            open(id, len, short).err(),
            Some(BlobError::Integrity(
                IntegrityError::Length { .. } | IntegrityError::NoChunk
            ))
        ));
    }
    // Said to be as long as it is, its last chunk is still not an end.
    let short = sealed[..BLOB_HEADER_LEN + 2 * SEALED_CHUNK_LEN].to_vec();
    let mut reader = open(id, 2 * chunk, short).expect("a header");
    assert!(is_damaged_at(reader.at(chunk), 1));

    // The blob of another id.
    let other = seal_blob(&keyring, &id_key, &b"other"[..], &mut Vec::new()).expect("sealed");
    let mut reader = open(other, len, sealed).expect("a header");
    assert!(is_damaged_at(reader.at(2 * chunk), 2));

    assert!(matches!(
        open(id, len, vec![0; 3]).err(),
        Some(BlobError::Integrity(IntegrityError::TruncatedHeader))
    ));
}
