//! The Rust VFS prototype: a shim that seals every page of the main
//! database, the WAL and the rollback journal with [`PageCipher`] on its
//! way to the VFS underneath, and opens it on the way back.
//!
//! - Page size is fixed at 4096 and the database must reserve
//!   [`RESERVE`] bytes per page (`SQLITE_FCNTL_RESERVE_BYTES` before the
//!   first write); a page 1 that says otherwise is refused at write time.
//! - Main database: every 4096-byte page is sealed, page 1 included, so the
//!   file carries no SQLite header in clear.
//! - WAL: the 32-byte file header stays in clear; each frame header stays
//!   in clear except its two checksum words, which are masked; each frame's
//!   page is sealed. While the wal-index is being recovered, a torn tail
//!   reads as zeros, which fails SQLite's frame checksum, so recovery ends
//!   the WAL there as it does for a torn frame without encryption. A torn
//!   tail is a frame that fails authentication (or whose reserved bytes
//!   were never written) right after a frame of the same WAL that opens,
//!   with no later frame of the same WAL that opens (see `torn_tail`). Any
//!   other failed open is an error, so a wrong key or a missing generation
//!   fails recovery before it can discard a frame.
//! - Rollback journal: page records are the only 4096-byte I/Os at an
//!   offset that is 4 modulo 8 (a 4-byte page number precedes each page,
//!   headers sit on sector boundaries); they are sealed, the rest stays in
//!   clear.
//! - Any other file (temporary database, statement journal, super-journal)
//!   is refused: with `SQLITE_TEMP_STORE=3` SQLite never asks for one.
//! - WAL shared memory is process memory, shared by every connection of
//!   the process to the same database (Tabellarius is one process holding
//!   an exclusive lock on its data directory). No `-shm` file exists, so
//!   the wal-index, which holds the last frame checksum, never reaches the
//!   disk.

use std::collections::HashMap;
use std::ffi::{CStr, c_int, c_void};
use std::sync::atomic::{AtomicU64, Ordering, fence};
use std::sync::{Arc, LazyLock, Mutex};

use libsqlite3_sys as ffi;

use crate::page::{
    NoncePool, PAGE_SIZE, PAYLOAD, PageCipher, PageError, RESERVE, Role, WAL_FRAME_HEADER,
};
use crate::shim::{self, ShimHead, inner_call};

const WAL_HEADER: u64 = 32;
const WAL_FRAME: u64 = (WAL_FRAME_HEADER + PAGE_SIZE) as u64;
const SHM_LOCKS: usize = ffi::SQLITE_SHM_NLOCK as usize;
/// WAL_RECOVER_LOCK of SQLite's wal.c: held exclusive while a connection
/// rebuilds the wal-index from the WAL file.
const SHM_RECOVER_LOCK: usize = 2;
const ATOMIC_WRITE_CAPABILITIES: c_int = 0x1ff | ffi::SQLITE_IOCAP_BATCH_ATOMIC;

#[derive(Default)]
pub struct Stats {
    pub seals: AtomicU64,
    pub opens: AtomicU64,
    pub open_failures: AtomicU64,
    pub torn_wal_frames: AtomicU64,
    pub partial_writes: AtomicU64,
    pub bad_header_writes: AtomicU64,
    pub refused_files: Mutex<Vec<String>>,
}

impl Stats {
    pub fn reset(&self) {
        for counter in [
            &self.seals,
            &self.opens,
            &self.open_failures,
            &self.torn_wal_frames,
            &self.partial_writes,
            &self.bad_header_writes,
        ] {
            counter.store(0, Ordering::SeqCst);
        }
        self.refused_files.lock().unwrap().clear();
    }
}

#[repr(C)]
pub struct EncVfs {
    head: ShimHead,
    cipher: PageCipher,
    pub stats: Stats,
}

/// Registers an encrypting VFS named `name` over `underlying`.
pub fn register(name: &str, underlying: &str, cipher: PageCipher) -> &'static EncVfs {
    let app = shim::register(
        name,
        underlying,
        EncVfs {
            head: ShimHead {
                underlying: std::ptr::null_mut(),
            },
            cipher,
            stats: Stats::default(),
        },
        OWN_SIZE,
        enc_open,
    );
    // SAFETY: shim::register leaks the app data, so it lives forever.
    unsafe { &*app }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Segment {
    Page,
    FrameHeader,
    Clear,
}

/// The segments of a file of `role` that the byte range [offset,
/// offset+len) touches, each with its own start and length.
fn segments(role: Role, offset: u64, len: usize) -> Vec<(Segment, u64, usize)> {
    let end = offset + len as u64;
    let mut out = Vec::new();
    match role {
        Role::Main => {
            let mut start = offset - offset % PAGE_SIZE as u64;
            while start < end {
                out.push((Segment::Page, start, PAGE_SIZE));
                start += PAGE_SIZE as u64;
            }
        }
        Role::Wal => {
            let mut position = offset;
            while position < end {
                let segment = if position < WAL_HEADER {
                    (Segment::Clear, 0, WAL_HEADER as usize)
                } else {
                    let within = (position - WAL_HEADER) % WAL_FRAME;
                    let frame = position - within;
                    if within < WAL_FRAME_HEADER as u64 {
                        (Segment::FrameHeader, frame, WAL_FRAME_HEADER)
                    } else {
                        (Segment::Page, frame + WAL_FRAME_HEADER as u64, PAGE_SIZE)
                    }
                };
                position = segment.1 + segment.2 as u64;
                out.push(segment);
            }
        }
        Role::Journal => {
            if len == PAGE_SIZE && offset % 8 == 4 {
                out.push((Segment::Page, offset, PAGE_SIZE));
            } else {
                out.push((Segment::Clear, offset, len));
            }
        }
    }
    out
}

struct ShmState {
    regions: Vec<*mut u8>,
    region_size: usize,
    /// Per lock slot: number of shared holders, or -1 when held exclusive.
    locks: [i32; SHM_LOCKS],
    users: usize,
}

// SAFETY: the region pointers are heap blocks owned by this state; SQLite
// synchronizes its own accesses to them through the locks below.
unsafe impl Send for ShmState {}

impl Drop for ShmState {
    fn drop(&mut self) {
        for region in self.regions.drain(..) {
            // SAFETY: each region was allocated by alloc_zeroed with this
            // layout in shm_map and is freed once, here.
            unsafe { std::alloc::dealloc(region, shm_layout(self.region_size)) };
        }
    }
}

fn shm_layout(size: usize) -> std::alloc::Layout {
    std::alloc::Layout::from_size_align(size, 8).expect("SQLite asks for 32 KiB regions")
}

struct ShmNode {
    state: Mutex<ShmState>,
}

static SHM_NODES: LazyLock<Mutex<HashMap<String, Arc<ShmNode>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct ShmHandle {
    node: Arc<ShmNode>,
    shared: u16,
    exclusive: u16,
}

struct FileState {
    role: Role,
    vfs: &'static EncVfs,
    scratch: Box<[u8]>,
    nonces: NoncePool,
    path: String,
    shm: Option<ShmHandle>,
}

#[repr(C)]
struct EncFile {
    base: ffi::sqlite3_file,
    inner: *mut ffi::sqlite3_file,
    state: *mut FileState,
}

const OWN_SIZE: usize = std::mem::size_of::<EncFile>().next_multiple_of(8);

/// # Safety
/// `file` is an open file of an encrypting VFS.
unsafe fn parts<'a>(file: *mut ffi::sqlite3_file) -> (*mut ffi::sqlite3_file, &'a mut FileState) {
    // SAFETY: SQLite passes back the block enc_open initialized as an
    // EncFile; a sqlite3_file is used by one connection at a time, so the
    // state is not aliased.
    unsafe {
        let own = file as *mut EncFile;
        ((*own).inner, &mut *(*own).state)
    }
}

unsafe extern "C" fn enc_open(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    // SAFETY: vfs is a shim registered by register(), whose app data is a
    // leaked EncVfs.
    let enc: &'static EncVfs = unsafe { &*((*vfs).pAppData as *const EncVfs) };
    // SAFETY: file is the block SQLite allocated for this VFS.
    unsafe { (*file).pMethods = std::ptr::null() };
    let display = if name.is_null() {
        "(temporary)".to_owned()
    } else {
        // SAFETY: a non-NULL name from SQLite is NUL-terminated.
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned()
    };
    let role = if flags & ffi::SQLITE_OPEN_MAIN_DB != 0 {
        Role::Main
    } else if flags & ffi::SQLITE_OPEN_WAL != 0 {
        Role::Wal
    } else if flags & ffi::SQLITE_OPEN_MAIN_JOURNAL != 0 {
        Role::Journal
    } else {
        enc.stats
            .refused_files
            .lock()
            .unwrap()
            .push(format!("{display} (flags {flags:#x})"));
        return ffi::SQLITE_CANTOPEN;
    };
    if name.is_null() {
        enc.stats.refused_files.lock().unwrap().push(display);
        return ffi::SQLITE_CANTOPEN;
    }
    // SAFETY: vfs is this shim, file the block SQLite allocated for it.
    let (rc, inner) = unsafe { shim::open_underlying(vfs, OWN_SIZE, name, file, flags, out_flags) };
    // SAFETY: inner was just initialized by the underlying xOpen.
    if rc != ffi::SQLITE_OK || unsafe { (*inner).pMethods.is_null() } {
        return rc;
    }
    let state = Box::new(FileState {
        role,
        vfs: enc,
        scratch: vec![0u8; PAGE_SIZE].into_boxed_slice(),
        nonces: NoncePool::new(),
        path: display,
        shm: None,
    });
    // SAFETY: file is the block SQLite allocated, at least OWN_SIZE bytes.
    unsafe {
        let own = file as *mut EncFile;
        (*own).inner = inner;
        (*own).state = Box::into_raw(state);
        (*own).base.pMethods = &ENC_IO;
    }
    rc
}

unsafe extern "C" fn enc_close(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: SQLite closes an open file of this VFS.
    let (inner, state) = unsafe { parts(file) };
    shm_detach(state);
    let rc = inner_call!(inner, xClose);
    // SAFETY: the state was leaked by enc_open and is freed once, here;
    // SQLite never uses a file after xClose.
    drop(unsafe { Box::from_raw(state as *mut FileState) });
    rc
}

fn file_size(inner: *mut ffi::sqlite3_file) -> Result<u64, c_int> {
    let mut size: i64 = 0;
    let rc = inner_call!(inner, xFileSize, &mut size);
    if rc == ffi::SQLITE_OK {
        Ok(size as u64)
    } else {
        Err(rc)
    }
}

unsafe extern "C" fn enc_read(
    file: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    // SAFETY: SQLite reads an open file of this VFS.
    let (inner, state) = unsafe { parts(file) };
    // SAFETY: SQLite hands amount writable bytes at buf.
    let out = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, amount as usize) };
    let offset = offset as u64;
    let end = offset + out.len() as u64;
    let mut short = false;
    // Recovery reads each frame whole (header and page in one read).
    let whole_frame_read = state.role == Role::Wal
        && offset >= WAL_HEADER
        && (offset - WAL_HEADER).is_multiple_of(WAL_FRAME)
        && out.len() as u64 == WAL_FRAME;
    for (segment, start, len) in segments(state.role, offset, out.len()) {
        let low = start.max(offset);
        let high = (start + len as u64).min(end);
        let part = &mut out[(low - offset) as usize..(high - offset) as usize];
        if segment == Segment::Clear {
            let rc = inner_call!(
                inner,
                xRead,
                part.as_mut_ptr() as *mut c_void,
                part.len() as c_int,
                low as i64
            );
            match rc {
                ffi::SQLITE_OK => {}
                ffi::SQLITE_IOERR_SHORT_READ => short = true,
                _ => return rc,
            }
            continue;
        }
        let whole = low == start && high == start + len as u64;
        let target: &mut [u8] = if whole {
            part
        } else {
            &mut state.scratch[..len]
        };
        let rc = inner_call!(
            inner,
            xRead,
            target.as_mut_ptr() as *mut c_void,
            len as c_int,
            start as i64
        );
        if rc == ffi::SQLITE_IOERR_SHORT_READ {
            match file_size(inner) {
                Ok(size) if start >= size => {
                    target.fill(0);
                    short = true;
                }
                Ok(_) => {
                    state
                        .vfs
                        .stats
                        .open_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return ffi::SQLITE_IOERR_DATA;
                }
                Err(rc) => return rc,
            }
        } else if rc != ffi::SQLITE_OK {
            return rc;
        } else if segment == Segment::Page {
            state.vfs.stats.opens.fetch_add(1, Ordering::Relaxed);
            if let Err(error) = state.vfs.cipher.open(target, state.role, start) {
                let torn = whole_frame_read
                    && recovering(&state.path)
                    && match torn_tail(inner, &state.vfs.cipher, offset, &error, target) {
                        Ok(torn) => torn,
                        Err(rc) => return rc,
                    };
                if torn {
                    target.fill(0);
                    state
                        .vfs
                        .stats
                        .torn_wal_frames
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                state
                    .vfs
                    .stats
                    .open_failures
                    .fetch_add(1, Ordering::Relaxed);
                return ffi::SQLITE_IOERR_DATA;
            }
        } else {
            state.vfs.cipher.mask_frame_header(target, start);
        }
        if !whole {
            let from = (low - start) as usize;
            out[(low - offset) as usize..(high - offset) as usize]
                .copy_from_slice(&state.scratch[from..from + (high - low) as usize]);
        }
    }
    if short {
        ffi::SQLITE_IOERR_SHORT_READ
    } else {
        ffi::SQLITE_OK
    }
}

/// Reads `buf.len()` bytes at `offset` from the underlying file; `false`
/// when the file ends before.
fn read_exact(inner: *mut ffi::sqlite3_file, buf: &mut [u8], offset: u64) -> Result<bool, c_int> {
    let rc = inner_call!(
        inner,
        xRead,
        buf.as_mut_ptr() as *mut c_void,
        buf.len() as c_int,
        offset as i64
    );
    match rc {
        ffi::SQLITE_OK => Ok(true),
        ffi::SQLITE_IOERR_SHORT_READ => Ok(false),
        rc => Err(rc),
    }
}

/// Whether the WAL frame at `frame`, whose page failed to open with
/// `error` during recovery, is a torn tail that recovery may drop:
///
/// - the failure is an authentication failure, or the page's reserved
///   bytes are all zero (never written); an unknown format byte or an
///   unknown key generation is always an error;
/// - the frame before it belongs to the same WAL (its salts match the WAL
///   header) and opens, so the key is right and the WAL is not empty;
/// - no later frame of the same WAL opens.
///
/// Frames of an earlier WAL left beyond the end (SQLite reuses the file)
/// carry other salts and are ignored.
fn torn_tail(
    inner: *mut ffi::sqlite3_file,
    cipher: &PageCipher,
    frame: u64,
    error: &PageError,
    page: &[u8],
) -> Result<bool, c_int> {
    let unwritten = page[PAYLOAD..].iter().all(|&byte| byte == 0);
    let candidate = match error {
        PageError::Authentication => true,
        PageError::UnknownFormat(_) => unwritten,
        PageError::UnknownGeneration(_) | PageError::Random => false,
    };
    if !candidate || frame < WAL_HEADER + WAL_FRAME {
        return Ok(false);
    }
    let mut header = [0u8; WAL_HEADER as usize];
    if !read_exact(inner, &mut header, 0)? {
        return Ok(false);
    }
    let salts = &header[16..24];
    let mut buffer = vec![0u8; WAL_FRAME as usize];
    let mut opens = |at: u64| -> Result<bool, c_int> {
        if !read_exact(inner, &mut buffer, at)? || buffer[8..16] != *salts {
            return Ok(false);
        }
        let page_offset = at + WAL_FRAME_HEADER as u64;
        Ok(cipher
            .open(&mut buffer[WAL_FRAME_HEADER..], Role::Wal, page_offset)
            .is_ok())
    };
    if !opens(frame - WAL_FRAME)? {
        return Ok(false);
    }
    let size = file_size(inner)?;
    let mut later = frame + WAL_FRAME;
    while later + WAL_FRAME <= size {
        if opens(later)? {
            return Ok(false);
        }
        later += WAL_FRAME;
    }
    Ok(true)
}

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

unsafe extern "C" fn enc_write(
    file: *mut ffi::sqlite3_file,
    buf: *const c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    // SAFETY: SQLite writes to an open file of this VFS.
    let (inner, state) = unsafe { parts(file) };
    // SAFETY: SQLite hands amount readable bytes at buf.
    let input = unsafe { std::slice::from_raw_parts(buf as *const u8, amount as usize) };
    let offset = offset as u64;
    let end = offset + input.len() as u64;
    for (segment, start, len) in segments(state.role, offset, input.len()) {
        let low = start.max(offset);
        let high = (start + len as u64).min(end);
        let part = &input[(low - offset) as usize..(high - offset) as usize];
        if segment == Segment::Clear {
            let rc = inner_call!(
                inner,
                xWrite,
                part.as_ptr() as *const c_void,
                part.len() as c_int,
                low as i64
            );
            if rc != ffi::SQLITE_OK {
                return rc;
            }
            continue;
        }
        if low != start || high != start + len as u64 {
            state
                .vfs
                .stats
                .partial_writes
                .fetch_add(1, Ordering::Relaxed);
            return ffi::SQLITE_IOERR_WRITE;
        }
        let sealed = &mut state.scratch[..len];
        sealed.copy_from_slice(part);
        if segment == Segment::Page {
            if sealed[..16] == SQLITE_HEADER[..]
                && (sealed[16..18] != (PAGE_SIZE as u16).to_be_bytes()
                    || sealed[20] as usize != RESERVE)
            {
                state
                    .vfs
                    .stats
                    .bad_header_writes
                    .fetch_add(1, Ordering::Relaxed);
                return ffi::SQLITE_IOERR_WRITE;
            }
            if state
                .vfs
                .cipher
                .seal(sealed, state.role, start, &mut state.nonces)
                .is_err()
            {
                return ffi::SQLITE_IOERR_WRITE;
            }
            state.vfs.stats.seals.fetch_add(1, Ordering::Relaxed);
        } else {
            state.vfs.cipher.mask_frame_header(sealed, start);
        }
        let rc = inner_call!(
            inner,
            xWrite,
            sealed.as_ptr() as *const c_void,
            len as c_int,
            start as i64
        );
        if rc != ffi::SQLITE_OK {
            return rc;
        }
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn enc_truncate(file: *mut ffi::sqlite3_file, size: i64) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xTruncate, size)
}

unsafe extern "C" fn enc_sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xSync, flags)
}

unsafe extern "C" fn enc_file_size(file: *mut ffi::sqlite3_file, out: *mut i64) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xFileSize, out)
}

unsafe extern "C" fn enc_lock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xLock, level)
}

unsafe extern "C" fn enc_unlock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xUnlock, level)
}

unsafe extern "C" fn enc_check_reserved(file: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xCheckReservedLock, out)
}

unsafe extern "C" fn enc_file_control(
    file: *mut ffi::sqlite3_file,
    op: c_int,
    arg: *mut c_void,
) -> c_int {
    if op == ffi::SQLITE_FCNTL_MMAP_SIZE {
        return ffi::SQLITE_NOTFOUND;
    }
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xFileControl, op, arg)
}

unsafe extern "C" fn enc_sector_size(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.0, xSectorSize)
}

unsafe extern "C" fn enc_device_characteristics(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: an open file of this VFS.
    let characteristics = inner_call!(unsafe { parts(file) }.0, xDeviceCharacteristics);
    characteristics & !ATOMIC_WRITE_CAPABILITIES
}

fn shm_attach(state: &mut FileState) -> &mut ShmHandle {
    if state.shm.is_none() {
        let mut nodes = SHM_NODES.lock().unwrap();
        let node = nodes
            .entry(state.path.clone())
            .or_insert_with(|| {
                Arc::new(ShmNode {
                    state: Mutex::new(ShmState {
                        regions: Vec::new(),
                        region_size: 0,
                        locks: [0; SHM_LOCKS],
                        users: 0,
                    }),
                })
            })
            .clone();
        node.state.lock().unwrap().users += 1;
        state.shm = Some(ShmHandle {
            node,
            shared: 0,
            exclusive: 0,
        });
    }
    state.shm.as_mut().expect("attached above")
}

/// Whether a connection of this process is rebuilding the wal-index of
/// the database whose WAL is `wal_path`.
fn recovering(wal_path: &str) -> bool {
    let Some(database) = wal_path.strip_suffix("-wal") else {
        return false;
    };
    let nodes = SHM_NODES.lock().unwrap();
    nodes
        .get(database)
        .is_some_and(|node| node.state.lock().unwrap().locks[SHM_RECOVER_LOCK] < 0)
}

fn shm_detach(state: &mut FileState) {
    let Some(handle) = state.shm.take() else {
        return;
    };
    let mut nodes = SHM_NODES.lock().unwrap();
    let mut shm = handle.node.state.lock().unwrap();
    for (slot, lock) in shm.locks.iter_mut().enumerate() {
        let bit = 1u16 << slot;
        if handle.shared & bit != 0 {
            *lock -= 1;
        }
        if handle.exclusive & bit != 0 {
            *lock = 0;
        }
    }
    shm.users -= 1;
    if shm.users == 0 {
        nodes.remove(&state.path);
    }
}

unsafe extern "C" fn enc_shm_map(
    file: *mut ffi::sqlite3_file,
    region: c_int,
    size: c_int,
    extend: c_int,
    out: *mut *mut c_void,
) -> c_int {
    // SAFETY: an open file of this VFS.
    let (_, state) = unsafe { parts(file) };
    let handle = shm_attach(state);
    let mut shm = handle.node.state.lock().unwrap();
    let size = size as usize;
    if shm.region_size == 0 {
        shm.region_size = size;
    } else if shm.region_size != size {
        return ffi::SQLITE_IOERR_SHMMAP;
    }
    let region = region as usize;
    let mut pointer = std::ptr::null_mut();
    if region < shm.regions.len() {
        pointer = shm.regions[region];
    } else if extend != 0 {
        while shm.regions.len() <= region {
            // SAFETY: the layout has a non-zero size.
            let block = unsafe { std::alloc::alloc_zeroed(shm_layout(size)) };
            if block.is_null() {
                return ffi::SQLITE_IOERR_SHMMAP;
            }
            shm.regions.push(block);
        }
        pointer = shm.regions[region];
    }
    // SAFETY: SQLite hands a writable pointer slot.
    unsafe { *out = pointer as *mut c_void };
    ffi::SQLITE_OK
}

/// The lock semantics of the unix VFS between connections of one process.
unsafe extern "C" fn enc_shm_lock(
    file: *mut ffi::sqlite3_file,
    offset: c_int,
    count: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: an open file of this VFS.
    let (_, state) = unsafe { parts(file) };
    let handle = shm_attach(state);
    let first = offset as usize;
    let last = first + count as usize;
    if last > SHM_LOCKS {
        return ffi::SQLITE_IOERR_SHMLOCK;
    }
    let mask: u16 = ((1u32 << last) - (1u32 << first)) as u16;
    let mut shm = handle.node.state.lock().unwrap();
    if flags & ffi::SQLITE_SHM_UNLOCK != 0 {
        if flags & ffi::SQLITE_SHM_SHARED != 0 {
            if handle.shared & mask != 0 {
                shm.locks[first] -= 1;
                handle.shared &= !mask;
            }
        } else if handle.exclusive & mask != 0 {
            shm.locks[first..last].fill(0);
            handle.exclusive &= !mask;
        }
        ffi::SQLITE_OK
    } else if flags & ffi::SQLITE_SHM_SHARED != 0 {
        if handle.shared & mask == 0 {
            if shm.locks[first] < 0 {
                return ffi::SQLITE_BUSY;
            }
            shm.locks[first] += 1;
            handle.shared |= mask;
        }
        ffi::SQLITE_OK
    } else {
        if shm.locks[first..last].iter().any(|&lock| lock != 0) {
            return ffi::SQLITE_BUSY;
        }
        shm.locks[first..last].fill(-1);
        handle.exclusive |= mask;
        ffi::SQLITE_OK
    }
}

unsafe extern "C" fn enc_shm_barrier(file: *mut ffi::sqlite3_file) {
    fence(Ordering::SeqCst);
    // SAFETY: an open file of this VFS.
    let (_, state) = unsafe { parts(file) };
    if let Some(handle) = &state.shm {
        drop(handle.node.state.lock().unwrap());
    }
}

unsafe extern "C" fn enc_shm_unmap(file: *mut ffi::sqlite3_file, _delete: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    let (_, state) = unsafe { parts(file) };
    shm_detach(state);
    ffi::SQLITE_OK
}

/// Version 2: shared memory, no xFetch, so SQLite never memory-maps a file
/// and every page goes through xRead and xWrite.
static ENC_IO: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2,
    xClose: Some(enc_close),
    xRead: Some(enc_read),
    xWrite: Some(enc_write),
    xTruncate: Some(enc_truncate),
    xSync: Some(enc_sync),
    xFileSize: Some(enc_file_size),
    xLock: Some(enc_lock),
    xUnlock: Some(enc_unlock),
    xCheckReservedLock: Some(enc_check_reserved),
    xFileControl: Some(enc_file_control),
    xSectorSize: Some(enc_sector_size),
    xDeviceCharacteristics: Some(enc_device_characteristics),
    xShmMap: Some(enc_shm_map),
    xShmLock: Some(enc_shm_lock),
    xShmBarrier: Some(enc_shm_barrier),
    xShmUnmap: Some(enc_shm_unmap),
    xFetch: None,
    xUnfetch: None,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_1_without_the_spike_layout_is_refused_at_its_first_write() {
        crate::proto::setup();
        let stats = crate::proto::rust_vfs_stats(crate::proto::Key::A);
        let directory = std::env::temp_dir().join(format!("s2-vfs-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        for (name, setup) in [
            ("no-reserve.db", "PRAGMA page_size = 4096"),
            ("large-pages.db", "PRAGMA page_size = 8192"),
        ] {
            let before = stats.bad_header_writes.load(Ordering::SeqCst);
            let connection = rusqlite::Connection::open_with_flags_and_vfs(
                directory.join(name),
                rusqlite::OpenFlags::default(),
                "s2-enc-a",
            )
            .unwrap();
            connection.execute_batch(setup).unwrap();
            let error = connection
                .execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1)")
                .unwrap_err();
            assert_eq!(
                error.sqlite_error().map(|failure| failure.extended_code),
                Some(ffi::SQLITE_IOERR_WRITE),
                "{name}"
            );
            assert!(
                stats.bad_header_writes.load(Ordering::SeqCst) > before,
                "{name}"
            );
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn main_database_reads_map_to_whole_pages() {
        assert_eq!(
            segments(Role::Main, 0, 100),
            vec![(Segment::Page, 0, PAGE_SIZE)]
        );
        assert_eq!(
            segments(Role::Main, 24, 16),
            vec![(Segment::Page, 0, PAGE_SIZE)]
        );
        assert_eq!(
            segments(Role::Main, 4096, 8192),
            vec![
                (Segment::Page, 4096, PAGE_SIZE),
                (Segment::Page, 8192, PAGE_SIZE)
            ]
        );
    }

    #[test]
    fn wal_frames_split_into_header_and_page() {
        let frame = WAL_HEADER + WAL_FRAME;
        assert_eq!(segments(Role::Wal, 0, 32), vec![(Segment::Clear, 0, 32)]);
        assert_eq!(
            segments(Role::Wal, frame, WAL_FRAME as usize),
            vec![
                (Segment::FrameHeader, frame, WAL_FRAME_HEADER),
                (Segment::Page, frame + 24, PAGE_SIZE)
            ]
        );
        assert_eq!(
            segments(Role::Wal, frame + 16, 8),
            vec![(Segment::FrameHeader, frame, WAL_FRAME_HEADER)]
        );
        assert_eq!(
            segments(Role::Wal, frame + 24, PAGE_SIZE),
            vec![(Segment::Page, frame + 24, PAGE_SIZE)]
        );
    }

    #[test]
    fn journal_page_records_are_the_only_sealed_journal_io() {
        assert_eq!(
            segments(Role::Journal, 4100, PAGE_SIZE),
            vec![(Segment::Page, 4100, PAGE_SIZE)]
        );
        assert_eq!(
            segments(Role::Journal, 4096, PAGE_SIZE),
            vec![(Segment::Clear, 4096, PAGE_SIZE)]
        );
        assert_eq!(
            segments(Role::Journal, 0, 28),
            vec![(Segment::Clear, 0, 28)]
        );
        assert_eq!(
            segments(Role::Journal, 4096, 4),
            vec![(Segment::Clear, 4096, 4)]
        );
    }
}
