//! The spool (AD-8, AD-15): where a message on its way in waits until it is
//! stored for good or refused. See the crate documentation, Spool.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tabellarius_crypto::{CHUNK_LEN, SpoolKey, SpoolOpener, SpoolSealer, TAG_LEN};
use tabellarius_types::limits::{
    OUTBOUND_SPOOL_FILES_BYTES, OUTBOUND_SPOOL_MEMORY_BYTES,
    OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES, SPOOL_FILES_BYTES, SPOOL_MEMORY_BYTES,
    SPOOL_MEMORY_PER_MESSAGE_BYTES, SPOOL_PIECE_BYTES,
};

use crate::error::StoreError;
use crate::pool::{OnPool, PoolHandle};
use crate::tree::{self, FileAccess};

/// What the messages of a spool may take.
#[derive(Clone, Copy)]
struct Shares {
    /// Of memory, together.
    all: usize,
    /// Of memory, each.
    one_message: usize,
    /// Of the disk, together.
    files: usize,
}

const SHARES: Shares = Shares {
    all: SPOOL_MEMORY_BYTES,
    one_message: SPOOL_MEMORY_PER_MESSAGE_BYTES,
    files: SPOOL_FILES_BYTES,
};

/// For the messages on their way out, apart from the others: a queue that goes
/// out at once refuses no mail that comes in.
const OUTBOUND_SHARES: Shares = Shares {
    all: OUTBOUND_SPOOL_MEMORY_BYTES,
    one_message: OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES,
    files: OUTBOUND_SPOOL_FILES_BYTES,
};

/// The spool of an open store ([`Store::spool`](crate::Store::spool)). Its
/// clones share its memory and its part of the disk.
#[derive(Clone)]
pub struct Spool {
    shared: Arc<Shared>,
}

struct Shared {
    directory: PathBuf,
    user: u32,
    key: SpoolKey,
    pool: PoolHandle,
    one_message: usize,
    memory: Arc<Share>,
    files: Arc<Share>,
    #[cfg(any(test, feature = "test-families"))]
    hangs: Arc<crate::seams::Hangs>,
}

/// So many bytes for all the messages.
struct Share {
    all: usize,
    left: AtomicUsize,
}

impl Share {
    fn new(all: usize) -> Arc<Self> {
        Arc::new(Self {
            all,
            left: AtomicUsize::new(all),
        })
    }

    fn in_use(&self) -> usize {
        self.all - self.left.load(Ordering::Relaxed)
    }
}

/// What one message has of a [`Share`], given back when this is dropped.
struct Taken {
    share: Arc<Share>,
    bytes: usize,
}

impl Taken {
    fn nothing_of(share: &Arc<Share>) -> Self {
        Self {
            share: Arc::clone(share),
            bytes: 0,
        }
    }

    /// Takes `bytes` more, unless there are not as many left.
    fn take(&mut self, bytes: usize) -> bool {
        let taken = self
            .share
            .left
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(bytes)
            });
        if taken.is_ok() {
            self.bytes += bytes;
        }
        taken.is_ok()
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.share.left.fetch_add(self.bytes, Ordering::Relaxed);
    }
}

impl Spool {
    /// A spool in `directory`, under `key`, which is of this process alone.
    pub(crate) fn new(
        directory: PathBuf,
        user: u32,
        pool: PoolHandle,
        key: SpoolKey,
        #[cfg(any(test, feature = "test-families"))] hangs: Arc<crate::seams::Hangs>,
    ) -> Self {
        Self::with_shares(
            directory,
            user,
            pool,
            key,
            SHARES,
            #[cfg(any(test, feature = "test-families"))]
            hangs,
        )
    }

    fn with_shares(
        directory: PathBuf,
        user: u32,
        pool: PoolHandle,
        key: SpoolKey,
        shares: Shares,
        #[cfg(any(test, feature = "test-families"))] hangs: Arc<crate::seams::Hangs>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                directory,
                user,
                key,
                pool,
                one_message: shares.one_message,
                memory: Share::new(shares.all),
                files: Share::new(shares.files),
                #[cfg(any(test, feature = "test-families"))]
                hangs,
            }),
        }
    }

    /// A spool beside this one, in the same directory and under `key`, with the
    /// shares of the mail on its way out.
    pub(crate) fn for_outbound(&self, key: SpoolKey) -> Self {
        let shared = &self.shared;
        Self::with_shares(
            shared.directory.clone(),
            shared.user,
            shared.pool.clone(),
            key,
            OUTBOUND_SHARES,
            #[cfg(any(test, feature = "test-families"))]
            Arc::clone(&shared.hangs),
        )
    }

    /// Takes a message that is read on the blocking pool.
    pub(crate) fn sink<'pool>(&self, on_pool: &'pool OnPool) -> SpoolSink<'pool> {
        SpoolSink {
            on_pool,
            writer: self.receive(),
            failed: None,
        }
    }

    /// Starts to receive a message.
    pub fn receive(&self) -> SpoolWriter {
        SpoolWriter {
            place: Some(Place::Memory(InMemory {
                pieces: Vec::new(),
                taken: Taken::nothing_of(&self.shared.memory),
                reserved: 0,
                may_spill: true,
                shared: Arc::clone(&self.shared),
            })),
            size: 0,
        }
    }

    /// Starts to receive a message that never goes to a file. It takes memory as
    /// it comes, and is lost with [`StoreError::SpoolMemoryFull`] when it has the
    /// share of one message, or the others have the rest.
    pub fn receive_without_a_file(&self) -> SpoolWriter {
        let mut writer = self.receive();
        if let Some(Place::Memory(held)) = &mut writer.place {
            held.may_spill = false;
        }
        writer
    }

    /// Starts to receive a message of `size` bytes that is sure to stay in
    /// memory, whose room it takes at once. Nothing when it is too large for
    /// that, or when the others have the room.
    pub fn receive_in_memory(&self, size: usize) -> Option<SpoolWriter> {
        let reserved = size.checked_next_multiple_of(SPOOL_PIECE_BYTES)?;
        let mut taken = Taken::nothing_of(&self.shared.memory);
        if reserved > self.shared.one_message || !taken.take(reserved) {
            return None;
        }
        Some(SpoolWriter {
            place: Some(Place::Memory(InMemory {
                pieces: Vec::new(),
                taken,
                reserved,
                may_spill: true,
                shared: Arc::clone(&self.shared),
            })),
            size: 0,
        })
    }

    /// Keeps the bytes of `pieces`, one after the other, in a file: for what is
    /// made at once and read slowly. They take none of the memory of the
    /// messages, and `held` stands for theirs: it is given back, or dropped,
    /// once they are written, whether or not this is still waited for.
    pub async fn keep_in_a_file<H: Send + 'static>(
        &self,
        pieces: Vec<String>,
        held: H,
    ) -> Result<(Spooled, H), StoreError> {
        let shared = Arc::clone(&self.shared);
        let work = move |on_pool: &OnPool| {
            // Dropped before `held`, also by an error.
            let (held, pieces) = (held, pieces);
            let mut writer = FileWriter::create(on_pool, &shared)?;
            let mut size = 0;
            for piece in pieces {
                size += piece.len();
                writer.append(on_pool, piece.as_bytes())?;
            }
            let contents = Arc::new(writer.finish(on_pool)?);
            Ok((Spooled { contents, size }, held))
        };
        self.shared.pool.run(work).await
    }

    /// The memory the messages of this spool hold together, in bytes: at
    /// most [`SPOOL_MEMORY_BYTES`].
    pub fn memory_in_use(&self) -> usize {
        self.shared.memory.in_use()
    }

    /// The bytes the files of this spool take together on the disk: at most
    /// [`SPOOL_FILES_BYTES`]. Those of a file that was removed count as long
    /// as somebody reads it.
    pub fn disk_in_use(&self) -> usize {
        self.shared.files.in_use()
    }
}

/// A message in memory, in pieces of [`SPOOL_PIECE_BYTES`] that never move,
/// so that no more is held than is counted.
struct InMemory {
    pieces: Vec<Vec<u8>>,
    taken: Taken,
    /// What of it no piece has yet.
    reserved: usize,
    /// Whether the message goes to a file when there is no more room.
    may_spill: bool,
    shared: Arc<Shared>,
}

impl InMemory {
    /// Counts one more piece, unless the message or the spool has its share.
    fn take_piece(&mut self) -> bool {
        if let Some(rest) = self.reserved.checked_sub(SPOOL_PIECE_BYTES) {
            self.reserved = rest;
            return true;
        }
        self.taken.bytes + SPOOL_PIECE_BYTES <= self.shared.one_message
            && self.taken.take(SPOOL_PIECE_BYTES)
    }

    /// Takes what there is room for, and gives back the rest.
    fn push<'bytes>(&mut self, mut bytes: &'bytes [u8]) -> &'bytes [u8] {
        while !bytes.is_empty() {
            let has_room = |piece: &&mut Vec<u8>| piece.len() < SPOOL_PIECE_BYTES;
            if let Some(piece) = self.pieces.last_mut().filter(has_room) {
                let (now, later) = bytes.split_at(bytes.len().min(SPOOL_PIECE_BYTES - piece.len()));
                piece.extend_from_slice(now);
                bytes = later;
            } else if self.take_piece() {
                self.pieces.push(Vec::with_capacity(SPOOL_PIECE_BYTES));
            } else {
                break;
            }
        }
        bytes
    }
}

/// A file of the spool. It is removed when this is dropped, whatever became
/// of the message, and always on the blocking pool.
struct SpoolFile {
    path: PathBuf,
    file: Option<File>,
    taken: Taken,
    pool: PoolHandle,
    is_removed: AtomicBool,
    #[cfg(any(test, feature = "test-families"))]
    hangs: Arc<crate::seams::Hangs>,
    /// Whether a reader came to its end.
    #[cfg(any(test, feature = "test-families"))]
    is_read: AtomicBool,
}

impl SpoolFile {
    /// The file, which is there from its creation to the drop.
    fn opened(&self) -> io::Result<&File> {
        self.file
            .as_ref()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// Adds `sealed` to the file. What an error leaves of it there is
    /// never read.
    fn write(&mut self, _on_pool: &OnPool, sealed: &[u8]) -> Result<(), StoreError> {
        if !self.taken.take(sealed.len()) {
            return Err(StoreError::SpoolFull);
        }
        self.opened()
            .and_then(|mut file| file.write_all(sealed))
            .map_err(StoreError::io("write", &self.path))
    }

    fn remove(&self, _on_pool: &OnPool) -> Result<(), StoreError> {
        if self.is_removed.load(Ordering::Acquire) {
            return Ok(());
        }
        remove_if_there(&self.path)?;
        self.is_removed.store(true, Ordering::Release);
        Ok(())
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let path = (!*self.is_removed.get_mut()).then(|| std::mem::take(&mut self.path));
        let file = self.file.take();
        let nothing = Taken::nothing_of(&self.taken.share);
        let taken = std::mem::replace(&mut self.taken, nothing);
        // What fails here is left to the sweep of the next start. Closing
        // the last handle on a file without a name frees its blocks, which
        // takes time: it goes to the pool as well.
        let _ = self.pool.submit(Box::new(move |_| {
            if let Some(path) = path {
                let _ = remove_if_there(&path);
            }
            drop(file);
            // Its blocks are free only now.
            drop(taken);
        }));
    }
}

fn remove_if_there(path: &Path) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(StoreError::io("delete", path)(error))
        }
        _ => Ok(()),
    }
}

/// A message on its way to a file: whole chunks are sealed and written once
/// more follows, the last ones wait in `pending`.
struct FileWriter {
    file: SpoolFile,
    sealer: SpoolSealer,
    pending: Vec<u8>,
}

impl FileWriter {
    fn create(on_pool: &OnPool, shared: &Shared) -> Result<Self, StoreError> {
        let sealer = shared.key.new_file().map_err(StoreError::SpoolKey)?;
        // Before the file is there, so that it goes whatever fails next.
        let mut file = SpoolFile {
            path: shared.directory.join(sealer.id()),
            file: None,
            taken: Taken::nothing_of(&shared.files),
            pool: shared.pool.clone(),
            is_removed: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-families"))]
            hangs: Arc::clone(&shared.hangs),
            #[cfg(any(test, feature = "test-families"))]
            is_read: AtomicBool::new(false),
        };
        file.file = Some(tree::open_private_file(
            on_pool,
            &file.path,
            shared.user,
            FileAccess::CreateOrOpen,
        )?);
        Ok(Self {
            file,
            sealer,
            pending: Vec::with_capacity(CHUNK_LEN + TAG_LEN),
        })
    }

    fn append(&mut self, on_pool: &OnPool, mut bytes: &[u8]) -> Result<(), StoreError> {
        while !bytes.is_empty() {
            if self.pending.len() == CHUNK_LEN {
                self.sealer
                    .seal(&mut self.pending)
                    .map_err(StoreError::SpoolKey)?;
                self.file.write(on_pool, &self.pending)?;
                self.pending.clear();
            }
            let (now, later) = bytes.split_at(bytes.len().min(CHUNK_LEN - self.pending.len()));
            self.pending.extend_from_slice(now);
            bytes = later;
        }
        Ok(())
    }

    fn finish(self, on_pool: &OnPool) -> Result<Contents, StoreError> {
        let Self {
            mut file,
            sealer,
            mut pending,
        } = self;
        let opener = sealer.finish(&mut pending).map_err(StoreError::SpoolKey)?;
        file.write(on_pool, &pending)?;
        Ok(Contents::File { file, opener })
    }
}

enum Place {
    Memory(InMemory),
    File(Box<FileWriter>),
}

/// A message being received. Dropping it gives the message up, with its
/// file.
pub struct SpoolWriter {
    /// `None` once a write failed or was given up in the middle.
    place: Option<Place>,
    size: usize,
}

impl SpoolWriter {
    /// Adds `bytes` to the message: in memory while the message and the
    /// spool have not their share, else in a file. After an error, or once
    /// the future is dropped before its end, the message is lost, and every
    /// later call fails.
    pub async fn append(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let place = match self.place.take().ok_or(StoreError::SpoolMessageLost)? {
            Place::Memory(mut held) => {
                let rest = held.push(bytes);
                if rest.is_empty() {
                    Place::Memory(held)
                } else if !held.may_spill {
                    return Err(StoreError::SpoolMemoryFull);
                } else {
                    Place::File(spill(held, rest.to_vec()).await?)
                }
            }
            Place::File(mut writer) if writer.pending.len() + bytes.len() <= CHUNK_LEN => {
                writer.pending.extend_from_slice(bytes);
                Place::File(writer)
            }
            Place::File(mut writer) => {
                let bytes = bytes.to_vec();
                let pool = writer.file.pool.clone();
                let work = move |on_pool: &OnPool| {
                    writer.append(on_pool, &bytes)?;
                    Ok(writer)
                };
                Place::File(pool.run(work).await?)
            }
        };
        self.place = Some(place);
        self.size += bytes.len();
        Ok(())
    }

    /// Ends the message.
    pub async fn finish(mut self) -> Result<Spooled, StoreError> {
        let contents = match self.place.take().ok_or(StoreError::SpoolMessageLost)? {
            Place::Memory(held) => Contents::Memory(held),
            Place::File(writer) => {
                let pool = writer.file.pool.clone();
                pool.run(move |on_pool| writer.finish(on_pool)).await?
            }
        };
        Ok(Spooled {
            contents: Arc::new(contents),
            size: self.size,
        })
    }
}

/// Moves a message from memory to a new file, and adds `rest` to it. The
/// memory is given back once the file has it all.
async fn spill(held: InMemory, rest: Vec<u8>) -> Result<Box<FileWriter>, StoreError> {
    let pool = held.shared.pool.clone();
    pool.run(move |on_pool| spill_on_pool(on_pool, held, &rest))
        .await
}

fn spill_on_pool(
    on_pool: &OnPool,
    held: InMemory,
    rest: &[u8],
) -> Result<Box<FileWriter>, StoreError> {
    let mut writer = FileWriter::create(on_pool, &held.shared)?;
    for piece in &held.pieces {
        writer.append(on_pool, piece)?;
    }
    writer.append(on_pool, rest)?;
    Ok(Box::new(writer))
}

/// A message on its way into a spool from the thread of the blocking pool that
/// reads it.
pub(crate) struct SpoolSink<'pool> {
    on_pool: &'pool OnPool,
    writer: SpoolWriter,
    /// What a write failed with: an [`io::Error`] would hide it.
    failed: Option<StoreError>,
}

impl SpoolSink<'_> {
    fn append(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let place = self.writer.place.take();
        let place = match place.ok_or(StoreError::SpoolMessageLost)? {
            Place::Memory(mut held) => match held.push(bytes) {
                [] => Place::Memory(held),
                rest => Place::File(spill_on_pool(self.on_pool, held, rest)?),
            },
            Place::File(mut writer) => {
                writer.append(self.on_pool, bytes)?;
                Place::File(writer)
            }
        };
        self.writer.place = Some(place);
        self.writer.size += bytes.len();
        Ok(())
    }

    /// What a write failed with, if one did.
    pub(crate) fn failure(&mut self) -> Option<StoreError> {
        self.failed.take()
    }

    /// Ends the message.
    pub(crate) fn finish(self) -> Result<Spooled, StoreError> {
        let SpoolWriter { place, size } = self.writer;
        let contents = match place.ok_or(StoreError::SpoolMessageLost)? {
            Place::Memory(held) => Contents::Memory(held),
            Place::File(writer) => writer.finish(self.on_pool)?,
        };
        Ok(Spooled {
            contents: Arc::new(contents),
            size,
        })
    }
}

impl Write for SpoolSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.append(bytes).map_err(|error| {
            let shown = io::Error::other(error.to_string());
            self.failed = Some(error);
            shown
        })?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Contents {
    Memory(InMemory),
    File {
        file: SpoolFile,
        opener: SpoolOpener,
    },
}

/// A message received whole. Its memory or its file is given back with the
/// last clone and the last reader of it.
#[derive(Clone)]
pub struct Spooled {
    contents: Arc<Contents>,
    size: usize,
}

impl Spooled {
    /// How many bytes it has.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Reads the message from its start. Reading one that is in a file
    /// blocks: do it on a thread that may. A file that is not what was
    /// written fails with [`io::ErrorKind::InvalidData`] or
    /// [`io::ErrorKind::UnexpectedEof`], maybe after its first chunks were
    /// given out: drop them.
    pub fn reader(&self) -> SpoolReader {
        SpoolReader {
            message: self.clone(),
            position: 0,
            chunk: Vec::new(),
            is_loaded: false,
        }
    }

    /// Removes the file, if there is one, before anybody is told what became
    /// of the message. A reader at work goes on.
    pub async fn discard(&self) -> Result<(), StoreError> {
        let Contents::File { file, .. } = &*self.contents else {
            return Ok(());
        };
        let pool = file.pool.clone();
        let contents = Arc::clone(&self.contents);
        pool.run(move |on_pool| match &*contents {
            Contents::File { file, .. } => file.remove(on_pool),
            Contents::Memory(_) => Ok(()),
        })
        .await
    }
}

/// Reads a [`Spooled`] message.
pub struct SpoolReader {
    message: Spooled,
    position: usize,
    /// The plaintext of the chunk of the file that `position` is in, once
    /// loaded.
    chunk: Vec<u8>,
    is_loaded: bool,
}

impl SpoolReader {
    /// The next bytes, up to `most` of them and none at the end alone, read on
    /// the blocking pool. `held` is what they are counted by: the reading has it
    /// until it is over, though nobody waits for it any more.
    pub async fn piece<H: Send + 'static>(
        mut self,
        most: usize,
        held: H,
    ) -> Result<(Self, Vec<u8>, H), StoreError> {
        let Contents::File { file, .. } = &*self.message.contents else {
            let mut piece = Vec::new();
            // Memory: nothing fails.
            let _ = self.by_ref().take(most as u64).read_to_end(&mut piece);
            return Ok((self, piece, held));
        };
        let pool = file.pool.clone();
        let work = move |_: &OnPool| {
            let mut piece = Vec::with_capacity(most.min(self.message.size - self.position));
            let read = self.by_ref().take(most as u64).read_to_end(&mut piece);
            if let (Err(error), Contents::File { file, .. }) = (read, &*self.message.contents) {
                return Err(StoreError::io("read", &file.path)(error));
            }
            Ok((self, piece, held))
        };
        pool.run(work).await
    }

    /// Reads and opens chunk `index` of the file.
    fn load(&mut self, index: usize) -> io::Result<()> {
        let Contents::File { file, opener } = &*self.message.contents else {
            return Ok(());
        };
        #[cfg(any(test, feature = "test-families"))]
        {
            file.hangs.hang_here(crate::seams::Hanging::Spool);
            if index == 0 && file.is_read.load(Ordering::Relaxed) {
                file.hangs.hang_here(crate::seams::Hanging::SpoolReadAgain);
            }
        }
        let start = index * CHUNK_LEN;
        let plaintext = (self.message.size - start).min(CHUNK_LEN);
        let is_last = start + plaintext == self.message.size;
        self.chunk.resize(plaintext + TAG_LEN, 0);
        let place = (index * (CHUNK_LEN + TAG_LEN)) as u64;
        file.opened()?.read_exact_at(&mut self.chunk, place)?;
        opener
            .open(index as u64, is_last, &mut self.chunk)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        self.chunk.truncate(plaintext);
        #[cfg(any(test, feature = "test-families"))]
        file.is_read.fetch_or(is_last, Ordering::Relaxed);
        Ok(())
    }
}

impl Read for SpoolReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.position == self.message.size || buffer.is_empty() {
            return Ok(0);
        }
        let in_file = matches!(&*self.message.contents, Contents::File { .. });
        if in_file && !self.is_loaded {
            self.load(self.position / CHUNK_LEN)?;
            self.is_loaded = true;
        }
        let here = match &*self.message.contents {
            Contents::Memory(held) => {
                &held.pieces[self.position / SPOOL_PIECE_BYTES][self.position % SPOOL_PIECE_BYTES..]
            }
            Contents::File { .. } => &self.chunk[self.position % CHUNK_LEN..],
        };
        let read = here.len().min(buffer.len());
        buffer[..read].copy_from_slice(&here[..read]);
        self.position += read;
        if self.position.is_multiple_of(CHUNK_LEN) {
            self.is_loaded = false;
        }
        Ok(read)
    }
}

/// Removes everything a stopped process left in the spool at `directory`:
/// nobody has the key of it any more
/// ([`DeletionHook::StartupSweep`](tabellarius_types::lifecycle::DeletionHook::StartupSweep)).
/// A link is removed, not followed. What cannot be removed only takes room:
/// it is logged and stays, since a server that does not start for it is
/// worse.
pub(crate) fn sweep(_on_pool: &OnPool, directory: &Path) -> Result<(), StoreError> {
    let entries = match fs::read_dir(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        entries => entries.map_err(StoreError::io("list", directory))?,
    };
    let mut left = 0_usize;
    let mut first = None;
    for entry in entries {
        if let Err(error) = entry.and_then(|entry| remove_entry(&entry)) {
            left += 1;
            first.get_or_insert(error);
        }
    }
    if let Some(error) = first {
        // Without the names: whoever left something there chose them.
        tracing::error!(left, %error, "the spool holds what cannot be removed");
    }
    Ok(())
}

fn remove_entry(entry: &fs::DirEntry) -> io::Result<()> {
    let path = entry.path();
    let removed = entry.file_type().and_then(|kind| {
        if kind.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        }
    });
    match removed {
        // Gone already, which is what was wanted.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::task::{Context, Waker};

    use super::*;
    use crate::pool::BlockingPool;
    use crate::test_support::{Scratch, on_pool, runtime};

    /// A spool in a directory of its own, whose pool has one thread: a job
    /// runs once those before it are done.
    struct Fixture {
        scratch: Scratch,
        pool: BlockingPool,
        runtime: tokio::runtime::Runtime,
        spool: Spool,
    }

    impl Fixture {
        fn new(name: &str, shares: Shares) -> Self {
            let scratch = Scratch::new(name);
            let pool = BlockingPool::new(NonZeroUsize::MIN);
            let user = on_pool(tree::running_user).expect("uid");
            let directory = scratch.path().to_path_buf();
            let key = SpoolKey::generate().expect("a key");
            let spool = Spool::with_shares(
                directory,
                user,
                pool.handle().clone(),
                key,
                shares,
                Arc::default(),
            );
            Self {
                scratch,
                pool,
                runtime: runtime(),
                spool,
            }
        }

        /// The files of the spool, once the jobs queued so far are done, and
        /// those they queued: a job whose caller left drops its file, which
        /// is removed by a job of its own.
        fn files(&self) -> Vec<PathBuf> {
            for _ in 0..2 {
                let done = self.pool.run(|_| Ok(()));
                self.runtime.block_on(done).expect("the pool serves");
            }
            fs::read_dir(self.scratch.path())
                .expect("listed")
                .map(|entry| entry.expect("an entry").path())
                .collect()
        }

        fn append(&self, writer: &mut SpoolWriter, bytes: &[u8]) {
            self.runtime.block_on(writer.append(bytes)).expect("taken");
        }

        /// `message` received in parts of `part` bytes.
        fn receive(&self, message: &[u8], part: usize) -> Spooled {
            let mut writer = self.spool.receive();
            for part in message.chunks(part) {
                self.append(&mut writer, part);
            }
            self.runtime.block_on(writer.finish()).expect("received")
        }

        /// What a reader of `spooled` gives, read on the pool.
        fn read(&self, spooled: &Spooled) -> io::Result<Vec<u8>> {
            let mut reader = spooled.reader();
            let read = move |_: &OnPool| {
                let mut read = Vec::new();
                Ok(reader.read_to_end(&mut read).map(|_| read))
            };
            self.runtime.block_on(self.pool.run(read)).expect("ran")
        }
    }

    /// Bytes no two chunks of which are the same.
    fn message(size: usize) -> Vec<u8> {
        (0..size)
            .map(|index| (index ^ (index >> 8) ^ (index >> 16)) as u8)
            .collect()
    }

    #[test]
    fn a_message_is_read_as_it_was_received_whatever_its_size() {
        let fixture = Fixture::new("spool-sizes", SHARES);
        let of_file = |chunks: usize| SHARES.one_message.max(chunks * CHUNK_LEN);
        for size in [
            0,
            1,
            SPOOL_PIECE_BYTES,
            SPOOL_PIECE_BYTES + 1,
            SHARES.one_message,
            SHARES.one_message + 1,
            of_file(5) - 1,
            of_file(5),
            of_file(5) + 1,
        ] {
            for part in [8 * 1024, 3 * CHUNK_LEN + 7] {
                let sent = message(size);
                let spooled = fixture.receive(&sent, part);
                assert_eq!(spooled.size(), size);
                let in_file = size > SHARES.one_message;
                assert_eq!(fixture.files().len(), usize::from(in_file), "{size}");
                for _ in 0..2 {
                    assert_eq!(fixture.read(&spooled).expect("read"), sent, "{size}");
                }
                drop(spooled);
                assert!(fixture.files().is_empty(), "{size}");
                assert_eq!(fixture.spool.memory_in_use(), 0);
            }
        }
    }

    /// A message that leaves is read on the pool into the spool of its own: the
    /// same bytes, in memory or in a file, and a full one says so.
    #[test]
    fn a_message_that_leaves_has_shares_of_its_own() {
        let fixture = Fixture::new("spool-outbound", SHARES);
        let outbound = fixture
            .spool
            .for_outbound(SpoolKey::generate().expect("a key"));
        let take = |spool: &Spool, sent: &[u8]| {
            let (spool, sent) = (spool.clone(), sent.to_vec());
            let taken = fixture.pool.run(move |on_pool| {
                let mut sink = spool.sink(on_pool);
                for part in sent.chunks(CHUNK_LEN + 7) {
                    if sink.write_all(part).is_err() {
                        return Err(sink.failure().expect("what the write failed with"));
                    }
                }
                sink.finish()
            });
            fixture.runtime.block_on(taken)
        };
        let in_memory = OUTBOUND_SHARES.one_message;
        for size in [0, 1, in_memory, in_memory + 1, 5 * CHUNK_LEN + 1] {
            let sent = message(size);
            let spooled = take(&outbound, &sent).expect("taken");
            assert_eq!(spooled.size(), size);
            assert_eq!(fixture.files().len(), usize::from(size > in_memory));
            assert_eq!(fixture.read(&spooled).expect("read"), sent, "{size}");
            assert_eq!(
                fixture.spool.memory_in_use(),
                0,
                "that of the mail received"
            );
            drop(spooled);
            assert_eq!(outbound.memory_in_use(), 0);
            assert!(fixture.files().is_empty());
        }

        let small = Fixture::new(
            "spool-outbound-full",
            Shares {
                files: CHUNK_LEN,
                ..SHARES
            },
        );
        let sent = message(SHARES.one_message + 2 * CHUNK_LEN);
        let refused = take(&small.spool, &sent).map(|_| ());
        let refused = refused.expect_err("no room");
        assert!(matches!(refused, StoreError::SpoolFull), "{refused:?}");
    }

    /// What is kept takes no memory of the messages, and what it is counted by
    /// comes back once it is written, and with each piece that is read.
    #[test]
    fn what_is_kept_is_in_a_file_and_read_in_pieces() {
        let fixture = Fixture::new("spool-kept", SHARES);
        for lengths in [&[][..], &[0, 1], &[CHUNK_LEN, 7, 2 * CHUNK_LEN]] {
            let pieces: Vec<String> = lengths.iter().map(|length| "a".repeat(*length)).collect();
            let whole = pieces.concat();
            let kept = fixture.spool.keep_in_a_file(pieces, "held");
            let (kept, held) = fixture.runtime.block_on(kept).expect("kept");
            assert_eq!((kept.size(), held), (whole.len(), "held"));
            assert_eq!(fixture.files().len(), 1);
            assert_eq!(fixture.spool.memory_in_use(), 0);
            let on_disk = fs::read(&fixture.files()[0]).expect("read");
            assert!(!on_disk.windows(4).any(|bytes| bytes == b"aaaa"));

            let mut reader = kept.reader();
            drop(kept);
            let mut read = Vec::new();
            loop {
                let next = reader.piece(CHUNK_LEN / 2 + 1, "held");
                let (rest, piece, _) = fixture.runtime.block_on(next).expect("read");
                reader = rest;
                assert!(piece.len() <= CHUNK_LEN / 2 + 1);
                if piece.is_empty() {
                    break;
                }
                read.extend(piece);
            }
            assert_eq!(read, whole.as_bytes());
            drop(reader);
            assert!(fixture.files().is_empty());
        }

        let shares = Shares {
            files: CHUNK_LEN,
            ..SHARES
        };
        let fixture = Fixture::new("spool-kept-full", shares);
        let pieces = vec!["a".repeat(CHUNK_LEN); 2];
        let refused = fixture.spool.keep_in_a_file(pieces, ());
        let refused = fixture.runtime.block_on(refused).map(|_| ());
        let refused = refused.expect_err("no room");
        assert!(matches!(refused, StoreError::SpoolFull), "{refused:?}");
        assert!(refused.is_disk_full());
        assert!(fixture.files().is_empty());
    }

    /// What nobody waits for any more is still counted until its job is over.
    #[test]
    fn a_job_of_what_is_kept_has_its_memory_to_its_end() {
        let fixture = Fixture::new("spool-kept-held", SHARES);
        let kept = fixture.spool.keep_in_a_file(vec!["kept".to_owned()], ());
        let (kept, ()) = fixture.runtime.block_on(kept).expect("kept");
        let held = Arc::new(());
        let (lets_go, waits) = std::sync::mpsc::channel::<()>();
        fixture.runtime.block_on(async {
            let context = &mut Context::from_waker(Waker::noop());
            // It has the one thread.
            let mut busy = Box::pin(fixture.pool.run(move |_| {
                let _ = waits.recv();
                Ok(())
            }));
            assert!(busy.as_mut().poll(context).is_pending());
            {
                let writes = fixture.spool.keep_in_a_file(Vec::new(), Arc::clone(&held));
                let reads = kept.reader().piece(1, Arc::clone(&held));
                let (mut writes, mut reads) = (Box::pin(writes), Box::pin(reads));
                assert!(writes.as_mut().poll(context).is_pending());
                assert!(reads.as_mut().poll(context).is_pending());
            }
            assert_eq!(Arc::strong_count(&held), 3, "they are under way");
            drop(lets_go);
            busy.await.expect("ran");
        });
        assert_eq!(fixture.files().len(), 1);
        assert_eq!(Arc::strong_count(&held), 1);
    }

    #[test]
    fn memory_is_shared_by_all_messages_and_the_next_one_takes_a_file() {
        let shares = Shares {
            all: 3 * SPOOL_PIECE_BYTES,
            one_message: 2 * SPOOL_PIECE_BYTES,
            ..SHARES
        };
        let fixture = Fixture::new("spool-shares", shares);
        let first = fixture.receive(&message(shares.one_message), 1000);
        assert_eq!(fixture.spool.memory_in_use(), shares.one_message);
        let second = fixture.receive(&message(SPOOL_PIECE_BYTES), 1000);
        assert_eq!(fixture.spool.memory_in_use(), shares.all);
        assert!(fixture.files().is_empty());

        let third = fixture.receive(b"no room is left", 1000);
        assert_eq!(fixture.files().len(), 1);
        assert_eq!(fixture.read(&third).expect("read"), b"no room is left");
        drop(first);
        assert_eq!(fixture.spool.memory_in_use(), SPOOL_PIECE_BYTES);
        let fourth = fixture.receive(b"there is again", 1000);
        assert_eq!(fixture.files().len(), 1);
        drop((second, third, fourth));
        assert_eq!(fixture.spool.memory_in_use(), 0);
        assert!(fixture.files().is_empty());
    }

    #[test]
    fn a_message_without_a_file_takes_memory_as_it_comes_and_is_lost_without_room() {
        let shares = Shares {
            all: 3 * SPOOL_PIECE_BYTES,
            one_message: 2 * SPOOL_PIECE_BYTES,
            ..SHARES
        };
        let fixture = Fixture::new("spool-no-file", shares);
        let append = |writer: &mut SpoolWriter, bytes: &[u8]| {
            let appended = fixture.runtime.block_on(writer.append(bytes));
            let full = matches!(appended, Err(StoreError::SpoolMemoryFull));
            assert!(full || appended.is_ok());
            !full
        };
        let [mut first, mut second] = [(); 2].map(|()| fixture.spool.receive_without_a_file());
        assert_eq!(fixture.spool.memory_in_use(), 0);
        let most = message(shares.one_message);
        assert!(append(&mut first, &most[..1]));
        assert_eq!(fixture.spool.memory_in_use(), SPOOL_PIECE_BYTES);
        assert!(append(&mut first, &most[1..]));
        // The others have the rest.
        assert!(append(&mut second, &most[..SPOOL_PIECE_BYTES]));
        assert!(!append(&mut second, b"a"));
        assert_eq!(fixture.spool.memory_in_use(), shares.one_message);
        let spooled = fixture.runtime.block_on(first.finish()).expect("received");
        assert_eq!(fixture.read(&spooled).expect("read"), most);
        drop(spooled);
        // One has its share.
        let mut third = fixture.spool.receive_without_a_file();
        assert!(append(&mut third, &most));
        assert!(!append(&mut third, b"a"));
        assert_eq!(fixture.spool.memory_in_use(), 0);
        assert!(fixture.files().is_empty());
    }

    #[test]
    fn a_message_whose_size_is_known_has_its_memory_before_it_comes() {
        let shares = Shares {
            all: 3 * SPOOL_PIECE_BYTES,
            one_message: 2 * SPOOL_PIECE_BYTES,
            ..SHARES
        };
        let fixture = Fixture::new("spool-reserved", shares);
        let size = SPOOL_PIECE_BYTES + 1;
        let mut writer = fixture.spool.receive_in_memory(size).expect("room");
        assert_eq!(fixture.spool.memory_in_use(), 2 * SPOOL_PIECE_BYTES);
        assert!(fixture.spool.receive_in_memory(size).is_none());
        let too_large = shares.one_message + 1;
        assert!(fixture.spool.receive_in_memory(too_large).is_none());
        // Another one takes what is left.
        let _other = fixture.receive(&message(SPOOL_PIECE_BYTES), 1000);

        fixture.append(&mut writer, &message(size));
        assert_eq!(fixture.spool.memory_in_use(), shares.all);
        let spooled = fixture.runtime.block_on(writer.finish()).expect("received");
        assert_eq!(fixture.read(&spooled).expect("read"), message(size));
        assert!(fixture.files().is_empty());
        drop(spooled);
        assert_eq!(fixture.spool.memory_in_use(), SPOOL_PIECE_BYTES);
    }

    #[test]
    fn the_files_share_the_disk_and_one_too_many_finds_it_full() {
        let sealed = |chunks: usize| chunks * (CHUNK_LEN + TAG_LEN);
        let shares = Shares {
            all: 0,
            one_message: 0,
            files: sealed(5),
        };
        let fixture = Fixture::new("spool-disk", shares);
        let on_disk = || {
            let files = fixture.files();
            let sizes = files
                .iter()
                .map(|file| fs::metadata(file).expect("a file").len());
            usize::try_from(sizes.sum::<u64>()).expect("a size")
        };
        let first = fixture.receive(&message(2 * CHUNK_LEN), 1000);
        let second = fixture.receive(&message(2 * CHUNK_LEN), 1000);
        assert_eq!(on_disk(), sealed(4));
        assert_eq!(fixture.spool.disk_in_use(), sealed(4));

        // Room for its first chunk and not for its last.
        let mut third = fixture.spool.receive();
        fixture.append(&mut third, &message(2 * CHUNK_LEN));
        assert_eq!(fixture.spool.disk_in_use(), shares.files);
        let refused = fixture.runtime.block_on(third.finish());
        let error = refused.err().expect("no room");
        assert!(error.is_disk_full(), "{error:?}");
        assert_eq!(on_disk(), sealed(4), "it left its file");
        assert_eq!(fixture.spool.disk_in_use(), sealed(4));

        // A file that is read still takes its room, name or not.
        let mut reader = first.reader();
        fixture.runtime.block_on(first.discard()).expect("gone");
        drop(first);
        assert_eq!(on_disk(), sealed(2));
        assert_eq!(fixture.spool.disk_in_use(), sealed(4));
        let mut read = Vec::new();
        reader.read_to_end(&mut read).expect("read");
        assert_eq!(read, message(2 * CHUNK_LEN));
        drop(reader);
        assert_eq!(on_disk(), sealed(2));
        assert_eq!(fixture.spool.disk_in_use(), sealed(2));
        let again = fixture.receive(&message(3 * CHUNK_LEN), 1000);
        drop((second, again));
        assert_eq!(on_disk(), 0);
        assert_eq!(fixture.spool.disk_in_use(), 0);
    }

    #[test]
    fn what_is_gone_already_is_no_fault_of_the_sweep() {
        let scratch = Scratch::new("spool-gone");
        fs::write(scratch.path().join("file"), "left").expect("written");
        fs::create_dir(scratch.path().join("directory")).expect("made");
        let entries: Vec<_> = fs::read_dir(scratch.path())
            .expect("listed")
            .map(|entry| entry.expect("an entry"))
            .collect();
        assert_eq!(entries.len(), 2);
        for _ in 0..2 {
            for entry in &entries {
                remove_entry(entry).expect("gone");
            }
        }
        let absent = scratch.path().join("absent");
        on_pool(move |on_pool| sweep(on_pool, &absent)).expect("nothing to remove");
    }

    #[test]
    fn a_file_shows_nothing_of_the_message() {
        let fixture = Fixture::new("spool-sealed", SHARES);
        let line = b"Subject: nobody else reads this\r\n";
        let _spooled = fixture.receive(&line.repeat(20_000), 1000);
        let files = fixture.files();
        let stored = fs::read(&files[0]).expect("read");
        assert!(stored.len() > line.len() * 20_000);
        assert!(!stored.windows(7).any(|part| part == b"Subject"));
        let name = files[0].file_name().expect("a name").to_string_lossy();
        assert!(name.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    }

    #[test]
    fn a_file_that_changed_is_not_read() {
        let fixture = Fixture::new("spool-changed", SHARES);
        let sent = message(5 * CHUNK_LEN);
        type Change = fn(&mut Vec<u8>);
        let changes: [(Change, io::ErrorKind); 4] = [
            (|file| file[0] ^= 1, io::ErrorKind::InvalidData),
            (
                |file| *file.last_mut().expect("a byte") ^= 1,
                io::ErrorKind::InvalidData,
            ),
            (
                |file| file.rotate_left(CHUNK_LEN + TAG_LEN),
                io::ErrorKind::InvalidData,
            ),
            (
                |file| file.truncate(file.len() - 1),
                io::ErrorKind::UnexpectedEof,
            ),
        ];
        for (change, kind) in changes {
            let spooled = fixture.receive(&sent, 1 << 16);
            let path = fixture.files().remove(0);
            let mut file = fs::read(&path).expect("read");
            change(&mut file);
            fs::write(&path, file).expect("written");
            let refused = fixture.read(&spooled).expect_err("refused");
            assert_eq!(refused.kind(), kind);
        }

        // The file of another message, sealed under another key.
        let (one, two) = (
            fixture.receive(&sent, 1 << 16),
            fixture.receive(&sent, 1 << 16),
        );
        let files = fixture.files();
        fs::copy(&files[0], &files[1]).expect("copied");
        let read = [fixture.read(&one).is_ok(), fixture.read(&two).is_ok()];
        assert_eq!(read.iter().filter(|&&is_read| is_read).count(), 1);
    }

    #[test]
    fn a_file_goes_when_it_is_discarded_and_its_reader_goes_on() {
        let fixture = Fixture::new("spool-discarded", SHARES);
        let sent = message(5 * CHUNK_LEN);
        let spooled = fixture.receive(&sent, 1 << 16);
        let mut reader = spooled.reader();
        assert_eq!(fixture.files().len(), 1);
        for _ in 0..2 {
            fixture.runtime.block_on(spooled.discard()).expect("gone");
            assert!(fixture.files().is_empty());
        }
        drop(spooled);
        let mut read = Vec::new();
        reader.read_to_end(&mut read).expect("read");
        assert!(read == sent);
    }

    #[test]
    fn a_message_given_up_leaves_nothing() {
        let fixture = Fixture::new("spool-given-up", SHARES);
        let mut writer = fixture.spool.receive();
        fixture.append(&mut writer, &message(5 * CHUNK_LEN));
        assert_eq!(fixture.files().len(), 1);
        drop(writer);
        assert!(fixture.files().is_empty());

        // Given up before it goes to its file: the one thread of the pool is
        // held until then.
        let (release, held) = std::sync::mpsc::channel::<()>();
        let hold = Box::new(move |_: &OnPool| {
            let _ = held.recv();
        });
        fixture.pool.submit(hold).expect("queued");
        let mut writer = fixture.spool.receive();
        let sent = message(5 * CHUNK_LEN);
        {
            let mut appending = std::pin::pin!(writer.append(&sent));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            let polled = std::future::Future::poll(appending.as_mut(), &mut context);
            assert!(polled.is_pending());
        }
        drop(release);
        let lost = fixture.runtime.block_on(writer.append(b"more"));
        assert!(matches!(lost, Err(StoreError::SpoolMessageLost)));
        let lost = fixture.runtime.block_on(writer.finish());
        assert!(matches!(lost, Err(StoreError::SpoolMessageLost)));
        assert!(fixture.files().is_empty());
        assert_eq!(fixture.spool.memory_in_use(), 0);
    }
}
