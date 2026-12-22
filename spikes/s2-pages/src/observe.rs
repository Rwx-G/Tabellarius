//! The observer: a pass-through VFS registered as `s2-observe` over the
//! default `unix` VFS, placed under every prototype. It sees exactly the
//! bytes a prototype hands to the operating system, so it records every
//! file SQLite opens and, while recording, every write that carries one of
//! the suite's sentinel strings, transient journals included.

use std::ffi::{CStr, c_int, c_void};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use libsqlite3_sys as ffi;

use crate::shim::{self, ShimHead, inner_call};

pub const NAME: &str = "s2-observe";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Main = 0,
    Wal = 1,
    Journal = 2,
    Other = 3,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Main, Kind::Wal, Kind::Journal, Kind::Other];

    fn from_flags(flags: c_int) -> Self {
        if flags & ffi::SQLITE_OPEN_MAIN_DB != 0 {
            Kind::Main
        } else if flags & ffi::SQLITE_OPEN_WAL != 0 {
            Kind::Wal
        } else if flags & ffi::SQLITE_OPEN_MAIN_JOURNAL != 0 {
            Kind::Journal
        } else {
            Kind::Other
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Main => "db",
            Kind::Wal => "wal",
            Kind::Journal => "journal",
            Kind::Other => "other",
        }
    }
}

pub struct Open {
    pub kind: Kind,
    pub flags: c_int,
    pub name: String,
}

pub struct Observer {
    recording: AtomicBool,
    patterns: Mutex<Vec<Vec<u8>>>,
    hits: Mutex<Vec<(Kind, usize)>>,
    opens: Mutex<Vec<Open>>,
    writes: [AtomicU64; 4],
    page_writes: [AtomicU64; 4],
    page_reads: [AtomicU64; 4],
}

pub static OBSERVER: Observer = Observer {
    recording: AtomicBool::new(false),
    patterns: Mutex::new(Vec::new()),
    hits: Mutex::new(Vec::new()),
    opens: Mutex::new(Vec::new()),
    writes: [const { AtomicU64::new(0) }; 4],
    page_writes: [const { AtomicU64::new(0) }; 4],
    page_reads: [const { AtomicU64::new(0) }; 4],
};

/// Counters of one observation window, by file kind.
#[derive(Clone, Debug, Default)]
pub struct Counts {
    pub page_writes: [u64; 4],
    pub page_reads: [u64; 4],
}

impl Observer {
    /// Clears the counters, the opens and the hits, and sets the sentinel
    /// patterns that writes are scanned for (none: no scan).
    pub fn reset(&self, patterns: &[&[u8]]) {
        *self.patterns.lock().unwrap() = patterns.iter().map(|p| p.to_vec()).collect();
        self.recording.store(!patterns.is_empty(), Ordering::SeqCst);
        self.hits.lock().unwrap().clear();
        self.opens.lock().unwrap().clear();
        for counters in [&self.writes, &self.page_writes, &self.page_reads] {
            for counter in counters {
                counter.store(0, Ordering::SeqCst);
            }
        }
    }

    pub fn counts(&self) -> Counts {
        let load =
            |counters: &[AtomicU64; 4]| counters.each_ref().map(|c| c.load(Ordering::SeqCst));
        Counts {
            page_writes: load(&self.page_writes),
            page_reads: load(&self.page_reads),
        }
    }

    /// Sentinel hits in writes since the last reset: (file kind, pattern).
    pub fn hits(&self) -> Vec<(Kind, usize)> {
        self.hits.lock().unwrap().clone()
    }

    /// Files opened since the last reset that are not a main database, a
    /// WAL or a rollback journal.
    pub fn unexpected_opens(&self) -> Vec<String> {
        self.opens
            .lock()
            .unwrap()
            .iter()
            .filter(|open| open.kind == Kind::Other)
            .map(|open| format!("{} (flags {:#x})", open.name, open.flags))
            .collect()
    }

    fn scan(&self, kind: Kind, bytes: &[u8]) {
        if !self.recording.load(Ordering::Relaxed) {
            return;
        }
        let patterns = self.patterns.lock().unwrap();
        for (index, pattern) in patterns.iter().enumerate() {
            if contains(bytes, pattern) {
                self.hits.lock().unwrap().push((kind, index));
            }
        }
    }
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[repr(C)]
struct ObsFile {
    base: ffi::sqlite3_file,
    inner: *mut ffi::sqlite3_file,
    kind: Kind,
}

const OWN_SIZE: usize = std::mem::size_of::<ObsFile>().next_multiple_of(8);

/// # Safety
/// `file` is an open file of this VFS.
unsafe fn parts<'a>(file: *mut ffi::sqlite3_file) -> &'a ObsFile {
    // SAFETY: SQLite passes back the block it allocated for this VFS, which
    // obs_open initialized as an ObsFile.
    unsafe { &*(file as *const ObsFile) }
}

pub fn register() {
    shim::register(
        NAME,
        "unix",
        ShimHead {
            underlying: std::ptr::null_mut(),
        },
        OWN_SIZE,
        obs_open,
    );
}

unsafe extern "C" fn obs_open(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    let kind = Kind::from_flags(flags);
    let display = if name.is_null() {
        "(temporary)".to_owned()
    } else {
        // SAFETY: a non-NULL name from SQLite is NUL-terminated.
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned()
    };
    OBSERVER.opens.lock().unwrap().push(Open {
        kind,
        flags,
        name: display,
    });
    // SAFETY: vfs is this shim, file the block SQLite allocated for it.
    let (rc, inner) = unsafe { shim::open_underlying(vfs, OWN_SIZE, name, file, flags, out_flags) };
    // SAFETY: file is the block SQLite allocated, at least OWN_SIZE bytes.
    unsafe {
        let own = file as *mut ObsFile;
        (*own).inner = inner;
        (*own).kind = kind;
        (*own).base.pMethods = if rc == ffi::SQLITE_OK && !(*inner).pMethods.is_null() {
            &OBS_IO
        } else {
            std::ptr::null()
        };
    }
    rc
}

unsafe extern "C" fn obs_close(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: SQLite closes an open file of this VFS.
    let own = unsafe { parts(file) };
    inner_call!(own.inner, xClose)
}

unsafe extern "C" fn obs_read(
    file: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    // SAFETY: SQLite reads an open file of this VFS.
    let own = unsafe { parts(file) };
    if amount as usize == crate::page::PAGE_SIZE {
        OBSERVER.page_reads[own.kind as usize].fetch_add(1, Ordering::Relaxed);
    }
    inner_call!(own.inner, xRead, buf, amount, offset)
}

unsafe extern "C" fn obs_write(
    file: *mut ffi::sqlite3_file,
    buf: *const c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    // SAFETY: SQLite writes to an open file of this VFS.
    let own = unsafe { parts(file) };
    OBSERVER.writes[own.kind as usize].fetch_add(1, Ordering::Relaxed);
    if amount as usize == crate::page::PAGE_SIZE {
        OBSERVER.page_writes[own.kind as usize].fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: SQLite hands amount readable bytes at buf.
    let bytes = unsafe { std::slice::from_raw_parts(buf as *const u8, amount as usize) };
    OBSERVER.scan(own.kind, bytes);
    inner_call!(own.inner, xWrite, buf, amount, offset)
}

unsafe extern "C" fn obs_truncate(file: *mut ffi::sqlite3_file, size: i64) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xTruncate, size)
}

unsafe extern "C" fn obs_sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xSync, flags)
}

unsafe extern "C" fn obs_file_size(file: *mut ffi::sqlite3_file, out: *mut i64) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xFileSize, out)
}

unsafe extern "C" fn obs_lock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xLock, level)
}

unsafe extern "C" fn obs_unlock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xUnlock, level)
}

unsafe extern "C" fn obs_check_reserved(file: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xCheckReservedLock, out)
}

unsafe extern "C" fn obs_file_control(
    file: *mut ffi::sqlite3_file,
    op: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xFileControl, op, arg)
}

unsafe extern "C" fn obs_sector_size(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xSectorSize)
}

unsafe extern "C" fn obs_device_characteristics(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xDeviceCharacteristics)
}

unsafe extern "C" fn obs_shm_map(
    file: *mut ffi::sqlite3_file,
    region: c_int,
    size: c_int,
    extend: c_int,
    out: *mut *mut c_void,
) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(
        unsafe { parts(file) }.inner,
        xShmMap,
        region,
        size,
        extend,
        out
    )
}

unsafe extern "C" fn obs_shm_lock(
    file: *mut ffi::sqlite3_file,
    offset: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xShmLock, offset, n, flags)
}

unsafe extern "C" fn obs_shm_barrier(file: *mut ffi::sqlite3_file) {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xShmBarrier)
}

unsafe extern "C" fn obs_shm_unmap(file: *mut ffi::sqlite3_file, delete: c_int) -> c_int {
    // SAFETY: an open file of this VFS.
    inner_call!(unsafe { parts(file) }.inner, xShmUnmap, delete)
}

/// Version 2: shared memory, no xFetch, so SQLite never memory-maps a file
/// and every byte goes through xRead and xWrite.
static OBS_IO: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2,
    xClose: Some(obs_close),
    xRead: Some(obs_read),
    xWrite: Some(obs_write),
    xTruncate: Some(obs_truncate),
    xSync: Some(obs_sync),
    xFileSize: Some(obs_file_size),
    xLock: Some(obs_lock),
    xUnlock: Some(obs_unlock),
    xCheckReservedLock: Some(obs_check_reserved),
    xFileControl: Some(obs_file_control),
    xSectorSize: Some(obs_sector_size),
    xDeviceCharacteristics: Some(obs_device_characteristics),
    xShmMap: Some(obs_shm_map),
    xShmLock: Some(obs_shm_lock),
    xShmBarrier: Some(obs_shm_barrier),
    xShmUnmap: Some(obs_shm_unmap),
    xFetch: None,
    xUnfetch: None,
};
