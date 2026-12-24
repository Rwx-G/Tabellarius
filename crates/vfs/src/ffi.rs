//! The C side of the VFS: its registration with SQLite, the `xOpen` and
//! `sqlite3_io_methods` callbacks, and the calls into the unix file
//! underneath. Every `unsafe` site of the crate but the wal-index memory
//! of `shm.rs` is here, each under its own `allow(unsafe_code)` and listed
//! in `UNSAFE.md`. The callbacks only translate between C and the safe
//! [`FileState`].
//!
//! The VFS is a copy of SQLite's `unix` VFS structure with `xOpen`,
//! `szOsFile`, `zName` and `pAppData` replaced. Every other method of the
//! unix VFS ignores its `sqlite3_vfs` argument (SQLite 3.54.1 `os_unix.c`;
//! only `unixOpen` reads `pAppData`), so they are used as they are.

use std::ffi::{CStr, OsStr, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::OnceLock;

use libsqlite3_sys as ffi;

use crate::database;
use crate::error::{PageFailure, RefusedFile, VfsError, clear_page_failure, record};
use crate::file::{CensusRequest, FileState};
use crate::layout::FileRole;
use crate::open_kind::classify_open;
use crate::shm::{LockError, LockRequest, MapError};

/// The name the VFS is registered under.
pub(crate) const VFS_NAME: &CStr = c"tabellarius-encrypted";

/// The private file control that runs a census of the main database file;
/// SQLite passes opcodes it does not know to the VFS.
pub(crate) const CENSUS_FILE_CONTROL: c_int = 0x5442_0001;

/// The private file control that has the main database file read by blocks of
/// as many bytes as the `usize` it is given.
pub(crate) const BLOCKS_FILE_CONTROL: c_int = 0x5442_0002;

/// Every atomic-write capability: SQLite would then write pages through a
/// batch or without a journal in ways the page cipher does not see whole.
const ATOMIC_WRITE_CAPABILITIES: c_int = ffi::SQLITE_IOCAP_ATOMIC
    | ffi::SQLITE_IOCAP_ATOMIC512
    | ffi::SQLITE_IOCAP_ATOMIC1K
    | ffi::SQLITE_IOCAP_ATOMIC2K
    | ffi::SQLITE_IOCAP_ATOMIC4K
    | ffi::SQLITE_IOCAP_ATOMIC8K
    | ffi::SQLITE_IOCAP_ATOMIC16K
    | ffi::SQLITE_IOCAP_ATOMIC32K
    | ffi::SQLITE_IOCAP_ATOMIC64K
    | ffi::SQLITE_IOCAP_BATCH_ATOMIC;

/// What SQLite allocates for each open file of this VFS: this struct, then
/// the unix file at [`OWN_SIZE`].
#[repr(C)]
struct EncryptedFile {
    base: ffi::sqlite3_file,
    state: *mut FileState,
}

const OWN_SIZE: usize = size_of::<EncryptedFile>().next_multiple_of(8);

/// The SQLite build options the VFS relies on, as
/// `sqlite3_compileoption_used` names them: temporary files kept in memory
/// (the VFS refuses them), `sqlite_dbpage` for the sweep, and double-quoted
/// words read only as identifiers, never as strings.
pub(crate) const REQUIRED_COMPILE_OPTIONS: [&CStr; 3] =
    [c"TEMP_STORE=3", c"ENABLE_DBPAGE_VTAB", c"DQS=0"];

/// Why the VFS could not be registered.
#[derive(Clone, Copy, Debug)]
enum RegistrationFailure {
    Sqlite(c_int),
    MissingCompileOption(&'static CStr),
}

static REGISTRATION: OnceLock<Result<(), RegistrationFailure>> = OnceLock::new();

/// Registers the VFS with SQLite once per process.
pub(crate) fn register() -> Result<(), VfsError> {
    match REGISTRATION.get_or_init(register_once) {
        Ok(()) => Ok(()),
        Err(RegistrationFailure::Sqlite(code)) => Err(VfsError::Registration(*code)),
        Err(RegistrationFailure::MissingCompileOption(option)) => {
            Err(VfsError::SqliteBuild(option))
        }
    }
}

/// The first of `options` that `used` says SQLite was built without.
fn first_missing(options: &[&'static CStr], used: impl Fn(&CStr) -> bool) -> Option<&'static CStr> {
    options.iter().copied().find(|&option| !used(option))
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
fn register_once() -> Result<(), RegistrationFailure> {
    let missing = first_missing(&REQUIRED_COMPILE_OPTIONS, |option| {
        // SAFETY: the option is a NUL-terminated C string literal.
        unsafe { ffi::sqlite3_compileoption_used(option.as_ptr()) != 0 }
    });
    if let Some(option) = missing {
        return Err(RegistrationFailure::MissingCompileOption(option));
    }
    register_vfs().map_err(RegistrationFailure::Sqlite)
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
fn register_vfs() -> Result<(), c_int> {
    // SAFETY: the name is a NUL-terminated literal; sqlite3_vfs_find
    // initializes SQLite and returns a registered VFS or null.
    let unix = unsafe { ffi::sqlite3_vfs_find(c"unix".as_ptr()) };
    if unix.is_null() {
        return Err(ffi::SQLITE_ERROR);
    }
    // SAFETY: a registered VFS stays valid for the life of the process and
    // is never written after registration; this copies it.
    let mut vfs = unsafe { *unix };
    let unix_file_size = usize::try_from(vfs.szOsFile).map_err(|_| ffi::SQLITE_ERROR)?;
    vfs.iVersion = 2;
    vfs.szOsFile = c_int::try_from(OWN_SIZE + unix_file_size.next_multiple_of(8))
        .map_err(|_| ffi::SQLITE_ERROR)?;
    vfs.pNext = ptr::null_mut();
    vfs.zName = VFS_NAME.as_ptr();
    vfs.pAppData = unix.cast();
    vfs.xOpen = Some(x_open);
    vfs.xSetSystemCall = None;
    vfs.xGetSystemCall = None;
    vfs.xNextSystemCall = None;
    let vfs: &'static mut ffi::sqlite3_vfs = Box::leak(Box::new(vfs));
    // SAFETY: the structure is leaked and its name is static, so both live
    // as long as the process, as SQLite requires of a registered VFS.
    match unsafe { ffi::sqlite3_vfs_register(vfs, 0) } {
        ffi::SQLITE_OK => Ok(()),
        code => Err(code),
    }
}

/// An open file of the unix VFS, inside the block SQLite allocated for an
/// [`EncryptedFile`]. It is only built by [`x_open`] once the unix `xOpen`
/// succeeded, and closed by [`x_close`] just before its [`FileState`] is
/// dropped.
pub(crate) struct InnerFile(*mut ffi::sqlite3_file);

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
impl InnerFile {
    fn methods(&self) -> &ffi::sqlite3_io_methods {
        // SAFETY: the unix xOpen succeeded, so pMethods points to its static
        // method table, which outlives the file.
        unsafe { &*(*self.0).pMethods }
    }

    pub(crate) fn read(&self, buffer: &mut [u8], offset: u64) -> c_int {
        let (Some(read), Ok(len), Ok(offset)) = (
            self.methods().xRead,
            c_int::try_from(buffer.len()),
            i64::try_from(offset),
        ) else {
            return ffi::SQLITE_IOERR_READ;
        };
        // SAFETY: the file is open; the buffer is writable for `len` bytes
        // and SQLite calls a file from one thread at a time.
        unsafe { read(self.0, buffer.as_mut_ptr().cast(), len, offset) }
    }

    pub(crate) fn write(&self, buffer: &[u8], offset: u64) -> c_int {
        let (Some(write), Ok(len), Ok(offset)) = (
            self.methods().xWrite,
            c_int::try_from(buffer.len()),
            i64::try_from(offset),
        ) else {
            return ffi::SQLITE_IOERR_WRITE;
        };
        // SAFETY: the file is open; the buffer is readable for `len` bytes.
        unsafe { write(self.0, buffer.as_ptr().cast(), len, offset) }
    }

    pub(crate) fn truncate(&self, size: i64) -> c_int {
        let Some(truncate) = self.methods().xTruncate else {
            return ffi::SQLITE_IOERR_TRUNCATE;
        };
        // SAFETY: the file is open.
        unsafe { truncate(self.0, size) }
    }

    pub(crate) fn sync(&self, flags: c_int) -> c_int {
        let Some(sync) = self.methods().xSync else {
            return ffi::SQLITE_IOERR_FSYNC;
        };
        // SAFETY: the file is open.
        unsafe { sync(self.0, flags) }
    }

    pub(crate) fn file_size(&self) -> Result<u64, c_int> {
        let Some(file_size) = self.methods().xFileSize else {
            return Err(ffi::SQLITE_IOERR_FSTAT);
        };
        let mut size: i64 = 0;
        // SAFETY: the file is open; `size` is a valid out pointer.
        match unsafe { file_size(self.0, &mut size) } {
            ffi::SQLITE_OK => u64::try_from(size).map_err(|_| ffi::SQLITE_IOERR_FSTAT),
            code => Err(code),
        }
    }

    pub(crate) fn lock(&self, level: c_int) -> c_int {
        let Some(lock) = self.methods().xLock else {
            return ffi::SQLITE_IOERR_LOCK;
        };
        // SAFETY: the file is open.
        unsafe { lock(self.0, level) }
    }

    pub(crate) fn unlock(&self, level: c_int) -> c_int {
        let Some(unlock) = self.methods().xUnlock else {
            return ffi::SQLITE_IOERR_UNLOCK;
        };
        // SAFETY: the file is open.
        unsafe { unlock(self.0, level) }
    }

    pub(crate) fn check_reserved_lock(&self, reserved: &mut c_int) -> c_int {
        let Some(check) = self.methods().xCheckReservedLock else {
            return ffi::SQLITE_IOERR_CHECKRESERVEDLOCK;
        };
        // SAFETY: the file is open; `reserved` is a valid out pointer.
        unsafe { check(self.0, reserved) }
    }

    /// # Safety
    /// `argument` is what SQLite passed with `op` to the encrypting file.
    pub(crate) unsafe fn file_control(&self, op: c_int, argument: *mut c_void) -> c_int {
        let Some(file_control) = self.methods().xFileControl else {
            return ffi::SQLITE_NOTFOUND;
        };
        // SAFETY: the file is open and `argument` is what SQLite meant for
        // this opcode (the caller's contract).
        unsafe { file_control(self.0, op, argument) }
    }

    pub(crate) fn sector_size(&self) -> c_int {
        match self.methods().xSectorSize {
            // SAFETY: the file is open.
            Some(sector_size) => unsafe { sector_size(self.0) },
            None => 0,
        }
    }

    pub(crate) fn device_characteristics(&self) -> c_int {
        match self.methods().xDeviceCharacteristics {
            // SAFETY: the file is open.
            Some(characteristics) => unsafe { characteristics(self.0) },
            None => 0,
        }
    }

    fn close(&self) -> c_int {
        let Some(close) = self.methods().xClose else {
            return ffi::SQLITE_IOERR_CLOSE;
        };
        // SAFETY: the file is open; x_close drops this value right after,
        // so the closed file is never used again.
        unsafe { close(self.0) }
    }
}

/// The state of an open file of this VFS.
///
/// # Safety
/// `file` is a file [`x_open`] opened and SQLite has not closed; SQLite
/// calls a file from one thread at a time, so the state is not aliased.
#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe fn state_of<'a>(file: *mut ffi::sqlite3_file) -> &'a mut FileState {
    // SAFETY: x_open initialized the block as an EncryptedFile whose state
    // is a leaked Box, freed only by x_close (the caller's contract).
    unsafe { &mut *(*file.cast::<EncryptedFile>()).state }
}

fn refuse(refused: RefusedFile) -> c_int {
    record(PageFailure::RefusedFile(refused));
    ffi::SQLITE_CANTOPEN
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_open(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    clear_page_failure();
    // SAFETY: SQLite hands a block of szOsFile bytes for this file; a null
    // pMethods tells it not to call xClose if the open fails.
    unsafe { (*file).pMethods = ptr::null() };
    let role = match classify_open(flags, !name.is_null()) {
        Ok(role) => role,
        Err(refused) => return refuse(refused),
    };
    // SAFETY: a non-null name from SQLite is NUL-terminated and outlives
    // the open file.
    let name_bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    let (database, registered_as) = match role {
        FileRole::Database => match database::attach_main(name_bytes) {
            Ok(state) => (state, Some(name_bytes.to_vec())),
            Err(refused) => return refuse(refused),
        },
        FileRole::Wal => {
            // SAFETY: SQLite builds a WAL name from its database name, which
            // is what sqlite3_filename_database expects; the result is a
            // NUL-terminated string that lives as long as the database name.
            let database_name = unsafe { CStr::from_ptr(ffi::sqlite3_filename_database(name)) };
            match database::find_for_wal(database_name.to_bytes()) {
                Ok(state) => (state, None),
                Err(refused) => return refuse(refused),
            }
        }
    };
    // SAFETY: pAppData is the unix VFS (register_once); szOsFile reserved
    // its file right after OWN_SIZE bytes, 8-byte aligned like the block.
    let (unix, inner) = unsafe {
        let unix: *mut ffi::sqlite3_vfs = (*vfs).pAppData.cast();
        let inner: *mut ffi::sqlite3_file = file.cast::<u8>().add(OWN_SIZE).cast();
        (*inner).pMethods = ptr::null();
        (unix, inner)
    };
    // SAFETY: the unix VFS is registered for the life of the process.
    let unix_open = unsafe { (*unix).xOpen };
    let code = match unix_open {
        // SAFETY: the unix xOpen gets SQLite's own arguments and the space
        // reserved for its file.
        Some(open) => unsafe { open(unix, name, inner, flags, out_flags) },
        None => ffi::SQLITE_CANTOPEN,
    };
    // SAFETY: inner was initialized above and possibly by the unix xOpen.
    let opened = code == ffi::SQLITE_OK && unsafe { !(*inner).pMethods.is_null() };
    if !opened {
        if registered_as.is_some() {
            database::detach_main(name_bytes);
        }
        return code;
    }
    let state = Box::new(FileState::new(
        role,
        database,
        InnerFile(inner),
        registered_as,
        PathBuf::from(OsStr::from_bytes(name_bytes)),
    ));
    // SAFETY: the block starts with an EncryptedFile (OWN_SIZE bytes).
    unsafe {
        let own = file.cast::<EncryptedFile>();
        (*own).state = Box::into_raw(state);
        (*own).base.pMethods = &IO_METHODS;
    }
    code
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_close(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: SQLite closes a file x_open opened, once; the state was
    // leaked by x_open and is reclaimed here only.
    let mut state = unsafe { Box::from_raw((*file.cast::<EncryptedFile>()).state) };
    let flushed = state.flush_pending_header();
    let database = state.database().clone();
    database.shm.detach(&mut state.shm);
    let code = state.inner().close();
    if let Some(name) = state.registered_as() {
        database::detach_main(name);
    }
    match flushed {
        Ok(()) => code,
        Err(flush_code) => flush_code,
    }
}

/// SQLite's buffer of `amount` bytes, or none when `amount` is negative.
///
/// # Safety
/// `buffer` is valid for `amount` bytes for the lifetime chosen.
#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe fn buffer_mut<'a>(buffer: *mut c_void, amount: c_int) -> Option<&'a mut [u8]> {
    let len = usize::try_from(amount).ok()?;
    // SAFETY: valid for `len` bytes (the caller's contract).
    Some(unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), len) })
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_read(
    file: *mut ffi::sqlite3_file,
    buffer: *mut c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    clear_page_failure();
    // SAFETY: SQLite reads a file x_open opened into `amount` writable
    // bytes at `buffer`.
    let (state, out) = unsafe { (state_of(file), buffer_mut(buffer, amount)) };
    match (out, u64::try_from(offset)) {
        (Some(out), Ok(offset)) => state.read(out, offset),
        _ => ffi::SQLITE_IOERR_READ,
    }
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_write(
    file: *mut ffi::sqlite3_file,
    buffer: *const c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    clear_page_failure();
    // SAFETY: SQLite writes `amount` readable bytes at `buffer` to a file
    // x_open opened.
    let (state, input) = unsafe {
        let input = usize::try_from(amount)
            .ok()
            .map(|len| std::slice::from_raw_parts(buffer.cast::<u8>(), len));
        (state_of(file), input)
    };
    match (input, u64::try_from(offset)) {
        (Some(input), Ok(offset)) => state.write(input, offset),
        _ => ffi::SQLITE_IOERR_WRITE,
    }
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_truncate(file: *mut ffi::sqlite3_file, size: i64) -> c_int {
    // SAFETY: a file x_open opened.
    unsafe { state_of(file) }.truncate(size)
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    // SAFETY: a file x_open opened.
    unsafe { state_of(file) }.sync(flags)
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_file_size(file: *mut ffi::sqlite3_file, size: *mut i64) -> c_int {
    // SAFETY: a file x_open opened.
    let state = unsafe { state_of(file) };
    let result = state
        .flush_pending_header()
        .and_then(|()| state.inner().file_size());
    match result.map(i64::try_from) {
        Ok(Ok(bytes)) => {
            // SAFETY: SQLite passes a valid out pointer.
            unsafe { *size = bytes };
            ffi::SQLITE_OK
        }
        Ok(Err(_)) => ffi::SQLITE_IOERR_FSTAT,
        Err(code) => code,
    }
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_lock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: a file x_open opened.
    unsafe { state_of(file) }.inner().lock(level)
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_unlock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: a file x_open opened.
    unsafe { state_of(file) }.inner().unlock(level)
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_check_reserved_lock(
    file: *mut ffi::sqlite3_file,
    reserved: *mut c_int,
) -> c_int {
    // SAFETY: a file x_open opened; SQLite passes a valid out pointer.
    unsafe { state_of(file).inner().check_reserved_lock(&mut *reserved) }
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_file_control(
    file: *mut ffi::sqlite3_file,
    op: c_int,
    argument: *mut c_void,
) -> c_int {
    // SAFETY: a file x_open opened.
    let state = unsafe { state_of(file) };
    match op {
        // No xFetch is offered, so SQLite never maps a file; refusing the
        // size keeps it that way if a later SQLite asks.
        ffi::SQLITE_FCNTL_MMAP_SIZE => ffi::SQLITE_NOTFOUND,
        CENSUS_FILE_CONTROL if state.role() == FileRole::Database => {
            // SAFETY: only database::run_census sends this opcode, with a
            // live CensusRequest; SQLite does not use the opcode itself.
            let request = unsafe { &mut *argument.cast::<CensusRequest<'_>>() };
            state.census(request);
            ffi::SQLITE_OK
        }
        BLOCKS_FILE_CONTROL if state.role() == FileRole::Database => {
            // SAFETY: only read_by_blocks sends this opcode, with a live
            // usize; SQLite does not use the opcode itself.
            state.read_by_blocks(unsafe { *argument.cast::<usize>() });
            ffi::SQLITE_OK
        }
        // SAFETY: the argument is what SQLite passed with this opcode.
        _ => unsafe { state.inner().file_control(op, argument) },
    }
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_sector_size(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: a file x_open opened.
    unsafe { state_of(file) }.inner().sector_size()
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_device_characteristics(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: a file x_open opened.
    let characteristics = unsafe { state_of(file) }.inner().device_characteristics();
    characteristics & !ATOMIC_WRITE_CAPABILITIES
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_shm_map(
    file: *mut ffi::sqlite3_file,
    region: c_int,
    size: c_int,
    extend: c_int,
    mapped: *mut *mut c_void,
) -> c_int {
    // SAFETY: a file x_open opened.
    let state = unsafe { state_of(file) };
    let (Ok(region), Ok(size)) = (usize::try_from(region), usize::try_from(size)) else {
        return ffi::SQLITE_IOERR_SHMMAP;
    };
    let database = state.database().clone();
    match database.shm.map(&mut state.shm, region, size, extend != 0) {
        Ok(pointer) => {
            // SAFETY: SQLite passes a valid out pointer.
            unsafe { *mapped = pointer.cast() };
            ffi::SQLITE_OK
        }
        Err(MapError::RegionSize | MapError::OutOfMemory) => ffi::SQLITE_IOERR_SHMMAP,
    }
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_shm_lock(
    file: *mut ffi::sqlite3_file,
    offset: c_int,
    count: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: a file x_open opened.
    let state = unsafe { state_of(file) };
    let (Ok(first), Ok(count)) = (usize::try_from(offset), usize::try_from(count)) else {
        return ffi::SQLITE_IOERR_SHMLOCK;
    };
    let unlock = flags & ffi::SQLITE_SHM_UNLOCK != 0;
    let shared = flags & ffi::SQLITE_SHM_SHARED != 0;
    let request = match (unlock, shared) {
        (true, true) => LockRequest::UnlockShared,
        (true, false) => LockRequest::UnlockExclusive,
        (false, true) => LockRequest::Shared,
        (false, false) => LockRequest::Exclusive,
    };
    let database = state.database().clone();
    match database.shm.lock(&mut state.shm, first, count, request) {
        Ok(()) => ffi::SQLITE_OK,
        Err(LockError::Busy) => ffi::SQLITE_BUSY,
        Err(LockError::InvalidRange) => ffi::SQLITE_IOERR_SHMLOCK,
    }
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_shm_barrier(file: *mut ffi::sqlite3_file) {
    // SAFETY: a file x_open opened.
    unsafe { state_of(file) }.database().shm.barrier();
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
unsafe extern "C" fn x_shm_unmap(file: *mut ffi::sqlite3_file, _delete: c_int) -> c_int {
    // SAFETY: a file x_open opened.
    let state = unsafe { state_of(file) };
    let database = state.database().clone();
    database.shm.detach(&mut state.shm);
    ffi::SQLITE_OK
}

/// Version 2: shared memory, no `xFetch`, so SQLite never memory-maps a
/// file and every page goes through `xRead` and `xWrite`.
static IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2,
    xClose: Some(x_close),
    xRead: Some(x_read),
    xWrite: Some(x_write),
    xTruncate: Some(x_truncate),
    xSync: Some(x_sync),
    xFileSize: Some(x_file_size),
    xLock: Some(x_lock),
    xUnlock: Some(x_unlock),
    xCheckReservedLock: Some(x_check_reserved_lock),
    xFileControl: Some(x_file_control),
    xSectorSize: Some(x_sector_size),
    xDeviceCharacteristics: Some(x_device_characteristics),
    xShmMap: Some(x_shm_map),
    xShmLock: Some(x_shm_lock),
    xShmBarrier: Some(x_shm_barrier),
    xShmUnmap: Some(x_shm_unmap),
    xFetch: None,
    xUnfetch: None,
};

/// A database handle's name for its main schema.
pub(crate) const MAIN_SCHEMA: &CStr = c"main";

/// Calls `sqlite3_file_control` on the main database of `connection`.
///
/// # Safety
/// `argument` is valid for what `op` makes SQLite or this VFS do with it.
#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
pub(crate) unsafe fn main_file_control(
    connection: &rusqlite::Connection,
    op: c_int,
    argument: *mut c_void,
) -> c_int {
    // SAFETY: the handle belongs to an open connection borrowed for this
    // call, the schema name is NUL-terminated, and the argument follows
    // the caller's contract.
    unsafe { ffi::sqlite3_file_control(connection.handle(), MAIN_SCHEMA.as_ptr(), op, argument) }
}

/// Sets how many bytes SQLite reserves at the end of every page of the
/// main database of `connection`; only effective before page 1 exists.
#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
pub(crate) fn set_reserved_bytes(connection: &rusqlite::Connection, bytes: c_int) -> c_int {
    let mut reserved = bytes;
    // SAFETY: SQLITE_FCNTL_RESERVE_BYTES reads and writes one c_int, and
    // `reserved` lives through the call.
    unsafe {
        main_file_control(
            connection,
            ffi::SQLITE_FCNTL_RESERVE_BYTES,
            (&raw mut reserved).cast(),
        )
    }
}

/// Runs a census of the main database file of `connection`.
#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
pub(crate) fn run_census(
    connection: &rusqlite::Connection,
    request: &mut CensusRequest<'_>,
) -> c_int {
    // SAFETY: x_file_control reads the request for this opcode while the
    // exclusive borrow lives; SQLite passes unknown opcodes to the VFS
    // unchanged.
    unsafe {
        main_file_control(
            connection,
            CENSUS_FILE_CONTROL,
            ptr::from_mut(request).cast(),
        )
    }
}

/// Has the main database file of `connection` read by blocks of `bytes`.
#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
pub(crate) fn read_by_blocks(connection: &rusqlite::Connection, mut bytes: usize) -> c_int {
    // SAFETY: x_file_control reads the number during this call, and SQLite
    // passes unknown opcodes to the VFS unchanged.
    unsafe { main_file_control(connection, BLOCKS_FILE_CONTROL, (&raw mut bytes).cast()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_names_each_required_option_sqlite_lacks() {
        for missing in REQUIRED_COMPILE_OPTIONS {
            assert_eq!(
                first_missing(&REQUIRED_COMPILE_OPTIONS, |option| option != missing),
                Some(missing)
            );
        }
        assert_eq!(first_missing(&REQUIRED_COMPILE_OPTIONS, |_| true), None);
    }
}
