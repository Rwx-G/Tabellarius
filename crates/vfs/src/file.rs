//! What one open file of the VFS does with SQLite's reads and writes, in
//! safe Rust over the underlying unix file ([`InnerFile`]).
//!
//! - Database file: every 4096-byte page is sealed, page 1 included; a
//!   page 1 without 4096-byte pages and 32 reserved bytes is refused. The
//!   one exception to "a page that does not authenticate fails the read"
//!   is SQLite's own read of the database header at open, which sees an
//!   empty file when page 2 proves the keys right (see
//!   [`DATABASE_HEADER_LEN`]).
//! - WAL: the file header stays in clear. A new frame's header is held
//!   back until its page, which SQLite writes right after it, arrives;
//!   then the page is sealed with the whole header in its associated data,
//!   the header's checksum words are masked, and both go to disk in one
//!   write. A header written over a frame this file already wrote in the
//!   current WAL (SQLite rewriting checksums at a commit) reseals the page
//!   on disk under the new header at once; a page written alone (a page
//!   rewritten inside a transaction) is sealed under the header on disk.
//! - Starting a WAL (writing its header, or truncating it to nothing)
//!   applies a requested generation switch.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_int;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use libsqlite3_sys as ffi;
use tabellarius_crypto::{KeyGeneration, NoncePool};

use crate::blocks::Blocks;
use crate::database::DatabaseState;
use crate::error::{PageFailure, record};
use crate::ffi::InnerFile;
use crate::layout::{
    self, FRAME_HEADER_LEN, FRAME_LEN, FileRole, Frame, FrameHeader, PAGE_SIZE, Page, Salts,
    Trailer, WAL_HEADER_LEN, WalWrite,
};
use crate::shm::ShmHandle;
use crate::torn_tail::{self, OpenFailure, Probe};

/// The salts SQLite writes in a frame header whose checksums it will
/// compute at the commit.
const UNSET_SALTS: Salts = [0; 8];

/// Pages the census reads from the database file per read.
const CENSUS_BATCH_PAGES: usize = 64;

/// The database header SQLite reads from the database file itself when a
/// connection opens (`sqlite3PagerReadFileheader`, 100 bytes at offset
/// 0), to learn the page size before it looks at the WAL. When page 1 of
/// the file does not authenticate but the keys are proven right, that
/// read sees an empty file instead: a checkpoint torn while writing page
/// 1 leaves the whole page in the WAL, which SQLite then reads it from and
/// the next checkpoint writes back. A read of the page itself still
/// fails, so a damaged page 1 the WAL does not hold never reads as data.
///
/// The keys must be proven right, by page 2 of the file or, when the file
/// has no page 2 yet (a young database torn at its first checkpoint), by
/// the first frame of the WAL: a wrong key or scope fails page 1 too, and
/// let through, SQLite would read every WAL frame as a torn tail and empty
/// the WAL when the connection closes.
const DATABASE_HEADER_LEN: u64 = 100;

/// What a census of the database file found: pages per generation, with
/// the pages already rewritten into the WAL counted under the newest
/// generation, and the pages a sweep should rewrite next.
#[derive(Debug, Default)]
pub(crate) struct Census {
    pub(crate) pages_by_generation: BTreeMap<KeyGeneration, u64>,
    pub(crate) candidates: Vec<(u32, KeyGeneration)>,
}

/// The arguments and result of a census, passed through a private file
/// control of the main database file.
pub(crate) struct CensusRequest<'a> {
    /// The database the caller means; a connection to another one fails
    /// the census with `SQLITE_MISUSE`.
    pub(crate) database: *const DatabaseState,
    /// The first and last page counted, both included, from 1.
    pub(crate) first_page: u64,
    pub(crate) last_page: u64,
    pub(crate) rewritten: &'a BTreeSet<u32>,
    pub(crate) max_candidates: usize,
    pub(crate) result: Result<Census, c_int>,
}

/// The state of one open file.
pub(crate) struct FileState {
    role: FileRole,
    database: Arc<DatabaseState>,
    inner: InnerFile,
    nonces: NoncePool,
    frame: Box<Frame>,
    page: Box<Page>,
    pending_header: Option<(u64, FrameHeader)>,
    /// The salts of the WAL this file last wrote a frame of, and the
    /// highest frame it wrote in it. A frame SQLite writes with zero salts
    /// (its checksums come later, at the commit) belongs to the WAL of the
    /// transaction's first frame, which always carries the real salts.
    written: Option<(Salts, u64)>,
    pub(crate) shm: ShmHandle,
    registered_as: Option<Vec<u8>>,
    path: PathBuf,
    /// Whether the directory that names the file was synced since SQLite
    /// opened it, for a WAL alone: the store syncs that of a new database.
    entry_synced: bool,
    /// How the database file is read, when it is by blocks.
    blocks: Option<Blocks>,
}

/// Which page a frame written to the WAL carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FramePage {
    /// The page SQLite wrote with the frame's header.
    Own,
    /// The page stored in the frame on disk, under a header SQLite
    /// rewrote.
    Stored,
}

fn fail(failure: PageFailure, code: c_int) -> c_int {
    record(failure);
    code
}

/// Reads into `target` the bytes at `start`; `Ok(false)` when the file
/// ends at or before `start`, a data error when it ends inside the unit.
fn read_unit(
    inner: &InnerFile,
    role: FileRole,
    target: &mut [u8],
    start: u64,
) -> Result<bool, c_int> {
    #[cfg(feature = "fault-injection")]
    crate::read_log::note(role, start, target.len());
    match inner.read(target, start) {
        ffi::SQLITE_OK => Ok(true),
        ffi::SQLITE_IOERR_SHORT_READ => match inner.file_size() {
            Ok(size) if start >= size => {
                target.fill(0);
                Ok(false)
            }
            Ok(_) => Err(fail(
                PageFailure::Unwritten {
                    role,
                    offset: start,
                },
                ffi::SQLITE_IOERR_DATA,
            )),
            Err(code) => Err(code),
        },
        code => Err(code),
    }
}

impl FileState {
    pub(crate) fn new(
        role: FileRole,
        database: Arc<DatabaseState>,
        inner: InnerFile,
        registered_as: Option<Vec<u8>>,
        path: PathBuf,
    ) -> Self {
        Self {
            path,
            entry_synced: role == FileRole::Database,
            role,
            database,
            inner,
            nonces: NoncePool::new(),
            frame: Box::new([0u8; FRAME_LEN]),
            page: Box::new([0u8; PAGE_SIZE]),
            pending_header: None,
            written: None,
            shm: ShmHandle::default(),
            registered_as,
            blocks: None,
        }
    }

    /// Reads by blocks of `bytes` from now on, or by pages again for zero.
    pub(crate) fn read_by_blocks(&mut self, bytes: usize) {
        self.blocks = Blocks::of(bytes);
    }

    pub(crate) fn role(&self) -> FileRole {
        self.role
    }

    pub(crate) fn database(&self) -> &Arc<DatabaseState> {
        &self.database
    }

    pub(crate) fn inner(&self) -> &InnerFile {
        &self.inner
    }

    pub(crate) fn registered_as(&self) -> Option<&[u8]> {
        self.registered_as.as_deref()
    }

    /// Reads `out.len()` bytes at `offset`, opening every page touched. On
    /// any error `out` is zeroed, so SQLite never sees unauthenticated
    /// bytes.
    pub(crate) fn read(&mut self, out: &mut [u8], offset: u64) -> c_int {
        let code = match self.flush_pending_header() {
            Err(code) => code,
            Ok(()) => match self.role {
                FileRole::Database => self.read_database(out, offset),
                FileRole::Wal => self.read_wal(out, offset),
            },
        };
        if code != ffi::SQLITE_OK && code != ffi::SQLITE_IOERR_SHORT_READ {
            out.fill(0);
        }
        code
    }

    fn read_database(&mut self, out: &mut [u8], offset: u64) -> c_int {
        let mut short = false;
        let len = out.len();
        for index in layout::pages_touched(offset, len) {
            let start = index * PAGE_SIZE as u64;
            let (in_page, in_out) = layout::overlap(start, PAGE_SIZE, offset, len);
            if let Some(blocks) = &mut self.blocks {
                blocks.read(&self.inner, start);
            }
            match read_unit(&self.inner, self.role, &mut self.page[..], start) {
                Ok(true) => {}
                Ok(false) => {
                    short = true;
                    out[in_out].fill(0);
                    continue;
                }
                Err(code) => return code,
            }
            let opened =
                self.database
                    .keys()
                    .open_page(FileRole::Database, start, None, &mut self.page);
            if let Err(failure) = opened {
                if start == 0
                    && offset + len as u64 <= DATABASE_HEADER_LEN
                    && failure == OpenFailure::Authentication
                    && self.keys_proven()
                {
                    out.fill(0);
                    return ffi::SQLITE_IOERR_SHORT_READ;
                }
                return fail(
                    PageFailure::of_open(failure, FileRole::Database, start),
                    ffi::SQLITE_IOERR_DATA,
                );
            }
            out[in_out].copy_from_slice(&self.page[in_page]);
        }
        if short {
            ffi::SQLITE_IOERR_SHORT_READ
        } else {
            ffi::SQLITE_OK
        }
    }

    /// Whether page 2 of the database file, or the first frame of the WAL
    /// when the file has no page 2, opens under this database's keys,
    /// which proves them right for the file (see [`DATABASE_HEADER_LEN`]).
    fn keys_proven(&mut self) -> bool {
        let start = PAGE_SIZE as u64;
        match read_unit(&self.inner, self.role, &mut self.page[..], start) {
            Ok(true) => self
                .database
                .keys()
                .open_page(FileRole::Database, start, None, &mut self.page)
                .is_ok(),
            Ok(false) => self.database.first_wal_frame_opens(),
            Err(_) => false,
        }
    }

    /// Syncs the file, then once the directory that names it. SQLite syncs
    /// the directory of a new WAL too, but takes a failure for a file
    /// system that cannot do it: a commit would then be told of that goes
    /// with its WAL when the power fails.
    pub(crate) fn sync(&mut self, flags: c_int) -> c_int {
        if let Err(code) = self.flush_pending_header() {
            return code;
        }
        #[cfg(feature = "fault-injection")]
        if crate::faults::sync_fails(&self.path, crate::faults::WalSync::File) {
            return ffi::SQLITE_IOERR_FSYNC;
        }
        let code = self.inner.sync(flags);
        if code != ffi::SQLITE_OK || self.entry_synced {
            return code;
        }
        match self.sync_directory() {
            Ok(()) => {
                self.entry_synced = true;
                ffi::SQLITE_OK
            }
            Err(_) => ffi::SQLITE_IOERR_DIR_FSYNC,
        }
    }

    fn sync_directory(&self) -> io::Result<()> {
        #[cfg(feature = "fault-injection")]
        if crate::faults::sync_fails(&self.path, crate::faults::WalSync::Directory) {
            return Err(io::ErrorKind::Other.into());
        }
        // SQLite gives absolute paths, so there is a directory.
        let directory = self.path.parent().ok_or(io::ErrorKind::NotFound)?;
        File::open(directory)?.sync_all()
    }

    /// Writes `buffer` at `offset` of the underlying file, unless it is the
    /// write [`crate::faults`] tears: then only its prefix is written and,
    /// once that prefix is on the file, the thread stops for good.
    fn write_through(&self, buffer: &[u8], offset: u64) -> c_int {
        #[cfg(feature = "fault-injection")]
        if let Some(kept) = crate::faults::torn_length(buffer.len(), self.role) {
            let code = self.inner.write(&buffer[..kept], offset);
            if code == ffi::SQLITE_OK {
                crate::faults::stop_after_tearing(self.role);
            }
            return code;
        }
        self.inner.write(buffer, offset)
    }

    fn read_wal(&mut self, out: &mut [u8], offset: u64) -> c_int {
        let len = out.len();
        let mut short = false;
        if offset < WAL_HEADER_LEN as u64 {
            let header_part = (WAL_HEADER_LEN - offset as usize).min(len);
            match self.inner.read(&mut out[..header_part], offset) {
                ffi::SQLITE_OK => {}
                ffi::SQLITE_IOERR_SHORT_READ => short = true,
                code => return code,
            }
        }
        // Recovery reads each frame whole; ordinary reads take a page only.
        let whole_frame = len == FRAME_LEN;
        for index in layout::frames_touched(offset, len) {
            let start = layout::frame_offset(index);
            let (in_frame, in_out) = layout::overlap(start, FRAME_LEN, offset, len);
            match read_unit(&self.inner, self.role, &mut self.frame[..], start) {
                Ok(true) => {}
                Ok(false) => {
                    short = true;
                    out[in_out].fill(0);
                    continue;
                }
                Err(code) => return code,
            }
            let opened = self.database.keys().open_frame(start, &mut self.frame);
            if let Err(failure) = opened {
                let recovering = whole_frame && start == offset && self.database.shm.recovering();
                let torn_in = if recovering {
                    match self.torn_tail(failure, index) {
                        Ok(torn_in) => torn_in,
                        Err(code) => return code,
                    }
                } else {
                    None
                };
                let Some(salts) = torn_in else {
                    return fail(
                        PageFailure::of_open(
                            failure,
                            FileRole::Wal,
                            start + FRAME_HEADER_LEN as u64,
                        ),
                        ffi::SQLITE_IOERR_DATA,
                    );
                };
                self.database.count_torn_frame(salts, index);
                out[in_out].fill(0);
                continue;
            }
            out[in_out].copy_from_slice(&self.frame[in_frame]);
        }
        if short {
            ffi::SQLITE_IOERR_SHORT_READ
        } else {
            ffi::SQLITE_OK
        }
    }

    /// The torn-tail rule (see [`torn_tail::is_torn_tail`]) applied to
    /// frame `index` of this WAL: the salts of the WAL when it is a torn
    /// tail.
    fn torn_tail(&self, failure: OpenFailure, index: u64) -> Result<Option<Salts>, c_int> {
        let mut wal_header = [0u8; WAL_HEADER_LEN];
        match self.inner.read(&mut wal_header, 0) {
            ffi::SQLITE_OK => {}
            ffi::SQLITE_IOERR_SHORT_READ => return Ok(None),
            code => return Err(code),
        }
        let salts = layout::wal_header_salts(&wal_header);
        let size = self.inner.file_size()?;
        let frames_in_file = size.saturating_sub(WAL_HEADER_LEN as u64) / FRAME_LEN as u64;
        let keys = self.database.keys();
        let mut probe: Box<Frame> = Box::new([0u8; FRAME_LEN]);
        let torn = torn_tail::is_torn_tail(failure, index, frames_in_file, |candidate| {
            let start = layout::frame_offset(candidate);
            match self.inner.read(&mut probe[..], start) {
                ffi::SQLITE_OK => {}
                ffi::SQLITE_IOERR_SHORT_READ => return Ok(Probe::Fails),
                code => return Err(code),
            }
            if FrameHeader::of(&probe).salts() != salts {
                return Ok(Probe::Fails);
            }
            Ok(match keys.open_frame(start, &mut probe) {
                Ok(()) => Probe::Opens {
                    commit: FrameHeader::of(&probe).is_commit(),
                },
                Err(_) => Probe::Fails,
            })
        })?;
        Ok(torn.then_some(salts))
    }

    /// Writes `input` at `offset`, sealing every page.
    pub(crate) fn write(&mut self, input: &[u8], offset: u64) -> c_int {
        match self.role {
            FileRole::Database => match self.flush_pending_header() {
                Ok(()) => self.write_database(input, offset),
                Err(code) => code,
            },
            FileRole::Wal => self.write_wal(input, offset),
        }
    }

    fn partial(&self, offset: u64, len: usize) -> c_int {
        fail(
            PageFailure::PartialWrite {
                role: self.role,
                offset,
                len,
            },
            ffi::SQLITE_IOERR_WRITE,
        )
    }

    fn write_database(&mut self, input: &[u8], offset: u64) -> c_int {
        let len = input.len();
        for index in layout::pages_touched(offset, len) {
            let start = index * PAGE_SIZE as u64;
            let (in_page, in_input) = layout::overlap(start, PAGE_SIZE, offset, len);
            if in_page != (0..PAGE_SIZE) {
                return self.partial(offset, len);
            }
            self.page.copy_from_slice(&input[in_input]);
            if start == 0
                && let Err(layout_error) = layout::check_page_one(&self.page)
            {
                return fail(
                    PageFailure::PageLayout(layout_error),
                    ffi::SQLITE_IOERR_WRITE,
                );
            }
            let sealed = self.database.keys().seal_page(
                &mut self.nonces,
                FileRole::Database,
                start,
                None,
                &mut self.page,
            );
            if let Err(failure) = sealed {
                return fail(failure, ffi::SQLITE_IOERR_WRITE);
            }
            let code = self.write_through(&self.page[..], start);
            if code != ffi::SQLITE_OK {
                return code;
            }
        }
        ffi::SQLITE_OK
    }

    fn write_wal(&mut self, input: &[u8], offset: u64) -> c_int {
        match layout::classify_wal_write(offset, input.len()) {
            WalWrite::FileHeader => match self.flush_pending_header() {
                Ok(()) => {
                    if offset == 0 {
                        self.database.keys_mut().apply_pending_switch();
                    }
                    self.write_through(input, offset)
                }
                Err(code) => code,
            },
            WalWrite::FrameHeader(index) => {
                if let Err(code) = self.flush_pending_header() {
                    return code;
                }
                let mut bytes = [0u8; FRAME_HEADER_LEN];
                bytes.copy_from_slice(input);
                let header = FrameHeader(bytes);
                self.pending_header = Some((index, header));
                if self.wrote_in_this_wal(index, &header) {
                    return match self.flush_pending_header() {
                        Ok(()) => ffi::SQLITE_OK,
                        Err(code) => code,
                    };
                }
                ffi::SQLITE_OK
            }
            WalWrite::FramePage(index) => {
                let header = match self.pending_header.take() {
                    Some((pending, header)) if pending == index => header,
                    other => {
                        self.pending_header = other;
                        if let Err(code) = self.flush_pending_header() {
                            return code;
                        }
                        match self.header_on_disk(index) {
                            Ok(header) => header,
                            Err(code) => return code,
                        }
                    }
                };
                self.frame[..FRAME_HEADER_LEN].copy_from_slice(&header.0);
                self.frame[FRAME_HEADER_LEN..].copy_from_slice(input);
                self.seal_and_write_frame(index, FramePage::Own)
            }
            WalWrite::WholeFrame(index) => {
                if let Err(code) = self.flush_pending_header() {
                    return code;
                }
                self.frame.copy_from_slice(input);
                self.seal_and_write_frame(index, FramePage::Own)
            }
            WalWrite::Partial => self.partial(offset, input.len()),
        }
    }

    /// Whether frame `index` of the WAL `header` belongs to was already
    /// written by this file: SQLite then rewrites its checksums, and
    /// writes no page after the header. A frame of a rolled-back
    /// transaction that a new frame reuses also counts; resealing it first
    /// is harmless, since its page follows at once.
    fn wrote_in_this_wal(&self, index: u64, header: &FrameHeader) -> bool {
        self.written
            .is_some_and(|(salts, highest)| salts == header.salts() && index <= highest)
    }

    /// The plaintext header of frame `index` as stored, authenticated by
    /// opening its page into the scratch frame.
    fn header_on_disk(&mut self, index: u64) -> Result<FrameHeader, c_int> {
        let start = layout::frame_offset(index);
        let rewrite = |failure| {
            fail(
                PageFailure::FrameRewrite {
                    offset: start,
                    failure,
                },
                ffi::SQLITE_IOERR_WRITE,
            )
        };
        if !read_unit(&self.inner, self.role, &mut self.frame[..], start)? {
            return Err(rewrite(OpenFailure::Unwritten));
        }
        self.database
            .keys()
            .open_frame(start, &mut self.frame)
            .map_err(rewrite)?;
        Ok(FrameHeader::of(&self.frame))
    }

    /// Seals the scratch frame under the current generation and writes it
    /// whole. Page one's layout is checked on a frame carrying its own
    /// page.
    fn seal_and_write_frame(&mut self, index: u64, page_of: FramePage) -> c_int {
        let start = layout::frame_offset(index);
        let (header, page) = layout::split_frame(&mut self.frame);
        if page_of == FramePage::Own
            && FrameHeader(*header).page_number() == 1
            && let Err(layout_error) = layout::check_page_one(page)
        {
            return fail(
                PageFailure::PageLayout(layout_error),
                ffi::SQLITE_IOERR_WRITE,
            );
        }
        let salts = FrameHeader(*header).salts();
        let sealed = self
            .database
            .keys()
            .seal_frame(&mut self.nonces, start, &mut self.frame);
        if let Err(failure) = sealed {
            return fail(failure, ffi::SQLITE_IOERR_WRITE);
        }
        let code = self.write_through(&self.frame[..], start);
        if code == ffi::SQLITE_OK {
            self.written = match self.written {
                Some((written_salts, highest))
                    if written_salts == salts || salts == UNSET_SALTS =>
                {
                    Some((written_salts, highest.max(index)))
                }
                written if salts == UNSET_SALTS => written,
                _ => Some((salts, index)),
            };
        }
        code
    }

    /// Writes a frame header held back: over a frame already on disk, its
    /// page is resealed under the new header.
    pub(crate) fn flush_pending_header(&mut self) -> Result<(), c_int> {
        let Some((index, header)) = self.pending_header.take() else {
            return Ok(());
        };
        self.header_on_disk(index)?;
        self.frame[..FRAME_HEADER_LEN].copy_from_slice(&header.0);
        // A frame of a rolled-back transaction that a new frame reuses holds
        // another page than the one the new header names, page one
        // included: SQLite writes that page next, and its frame is checked
        // then.
        match self.seal_and_write_frame(index, FramePage::Stored) {
            ffi::SQLITE_OK => Ok(()),
            code => Err(code),
        }
    }

    /// Truncates the file; a WAL truncated to nothing holds no frame, so a
    /// requested generation switch applies.
    pub(crate) fn truncate(&mut self, size: i64) -> c_int {
        if let Err(code) = self.flush_pending_header() {
            return code;
        }
        let code = self.inner.truncate(size);
        if code == ffi::SQLITE_OK && self.role == FileRole::Wal && size == 0 {
            self.database.keys_mut().apply_pending_switch();
        }
        code
    }

    /// Counts the pages of a range of the database file per generation and picks the
    /// pages a sweep rewrites next: sealed under another generation than
    /// the newest, which database pages are sealed under, and not already
    /// rewritten into the WAL.
    pub(crate) fn census(&self, request: &mut CensusRequest<'_>) {
        request.result = if std::ptr::eq(Arc::as_ptr(&self.database), request.database) {
            self.count_pages(request)
        } else {
            Err(ffi::SQLITE_MISUSE)
        };
    }

    fn count_pages(&self, request: &CensusRequest<'_>) -> Result<Census, c_int> {
        let newest = self.database.keys().newest();
        let mut census = Census::default();
        let mut buffer = vec![0u8; CENSUS_BATCH_PAGES * PAGE_SIZE];
        let mut first_page = request.first_page.max(1);
        while first_page <= request.last_page {
            let pages = (request.last_page - first_page + 1).min(CENSUS_BATCH_PAGES as u64);
            let chunk = &mut buffer[..pages as usize * PAGE_SIZE];
            let start = (first_page - 1) * PAGE_SIZE as u64;
            let readable = match self.inner.read(chunk, start) {
                ffi::SQLITE_OK => pages,
                ffi::SQLITE_IOERR_SHORT_READ => {
                    let size = self.inner.file_size()?;
                    size.saturating_sub(start) / PAGE_SIZE as u64
                }
                code => return Err(code),
            };
            let (whole_pages, _) = chunk.as_chunks::<PAGE_SIZE>();
            for (number, page) in (first_page..).zip(whole_pages.iter().take(readable as usize)) {
                let Trailer::Sealed { generation, .. } = layout::read_trailer(page) else {
                    continue;
                };
                let Ok(number) = u32::try_from(number) else {
                    continue;
                };
                let rewritten = request.rewritten.contains(&number);
                let counted_as = if rewritten { newest } else { generation };
                *census.pages_by_generation.entry(counted_as).or_default() += 1;
                if counted_as != newest && census.candidates.len() < request.max_candidates {
                    census.candidates.push((number, generation));
                }
            }
            if readable < pages {
                break;
            }
            first_page += pages;
        }
        Ok(census)
    }
}
