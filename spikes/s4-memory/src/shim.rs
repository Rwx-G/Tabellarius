//! Copied unchanged from `spikes/s2-pages/src/shim.rs` (story 1.4); only this
//! header was added.
//!
//! What the two VFS shims of the spike share: the VFS-level methods that
//! only forward to the VFS underneath, and the registration of a shim.
//!
//! A shim's `pAppData` points to a `#[repr(C)]` struct whose first field is
//! the underlying VFS, so these forwarding methods serve both shims.

use std::ffi::{CString, c_char, c_int, c_void};
use std::ptr;

use libsqlite3_sys as ffi;

#[repr(C)]
pub struct ShimHead {
    pub underlying: *mut ffi::sqlite3_vfs,
}

// SAFETY: the pointer names a registered VFS, set once at registration and
// only read afterwards; SQLite VFS objects are safe to use from any thread.
unsafe impl Send for ShimHead {}
// SAFETY: as above, the head is never written after registration.
unsafe impl Sync for ShimHead {}

/// Returns the VFS under `vfs`.
///
/// # Safety
/// `vfs` is a shim registered by [`register`].
unsafe fn underlying(vfs: *mut ffi::sqlite3_vfs) -> *mut ffi::sqlite3_vfs {
    // SAFETY: register() stores a pointer to a leaked struct starting with
    // a ShimHead in pAppData, and never frees it.
    unsafe { (*((*vfs).pAppData as *const ShimHead)).underlying }
}

macro_rules! forward {
    ($vfs:ident, $method:ident $(, $arg:expr)*) => {{
        // SAFETY: the underlying VFS is a registered SQLite VFS, which
        // outlives every shim built on it, and its methods take the same
        // arguments SQLite handed to the shim.
        unsafe {
            let real = underlying($vfs);
            ((*real).$method.expect(concat!("underlying VFS has ", stringify!($method))))(real $(, $arg)*)
        }
    }};
}

unsafe extern "C" fn delete(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    sync_dir: c_int,
) -> c_int {
    forward!(vfs, xDelete, name, sync_dir)
}

unsafe extern "C" fn access(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    forward!(vfs, xAccess, name, flags, out)
}

unsafe extern "C" fn full_pathname(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    size: c_int,
    out: *mut c_char,
) -> c_int {
    forward!(vfs, xFullPathname, name, size, out)
}

unsafe extern "C" fn dl_open(vfs: *mut ffi::sqlite3_vfs, name: *const c_char) -> *mut c_void {
    forward!(vfs, xDlOpen, name)
}

unsafe extern "C" fn dl_error(vfs: *mut ffi::sqlite3_vfs, size: c_int, out: *mut c_char) {
    forward!(vfs, xDlError, size, out)
}

type DlSymbol = Option<unsafe extern "C" fn(*mut ffi::sqlite3_vfs, *mut c_void, *const c_char)>;

unsafe extern "C" fn dl_sym(
    vfs: *mut ffi::sqlite3_vfs,
    handle: *mut c_void,
    symbol: *const c_char,
) -> DlSymbol {
    forward!(vfs, xDlSym, handle, symbol)
}

unsafe extern "C" fn dl_close(vfs: *mut ffi::sqlite3_vfs, handle: *mut c_void) {
    forward!(vfs, xDlClose, handle)
}

unsafe extern "C" fn randomness(
    vfs: *mut ffi::sqlite3_vfs,
    size: c_int,
    out: *mut c_char,
) -> c_int {
    forward!(vfs, xRandomness, size, out)
}

unsafe extern "C" fn sleep(vfs: *mut ffi::sqlite3_vfs, microseconds: c_int) -> c_int {
    forward!(vfs, xSleep, microseconds)
}

unsafe extern "C" fn current_time(vfs: *mut ffi::sqlite3_vfs, out: *mut f64) -> c_int {
    forward!(vfs, xCurrentTime, out)
}

unsafe extern "C" fn last_error(
    vfs: *mut ffi::sqlite3_vfs,
    size: c_int,
    out: *mut c_char,
) -> c_int {
    forward!(vfs, xGetLastError, size, out)
}

unsafe extern "C" fn current_time_int64(
    vfs: *mut ffi::sqlite3_vfs,
    out: *mut ffi::sqlite3_int64,
) -> c_int {
    forward!(vfs, xCurrentTimeInt64, out)
}

pub type OpenFn = unsafe extern "C" fn(
    *mut ffi::sqlite3_vfs,
    ffi::sqlite3_filename,
    *mut ffi::sqlite3_file,
    c_int,
    *mut c_int,
) -> c_int;

/// Registers a shim named `name` over the VFS `underlying_name`. `app` is
/// leaked and must start with a [`ShimHead`]; `file_size` is the size of
/// the shim's file struct, the underlying file is placed right after it.
/// Returns the leaked app data.
pub fn register<T>(
    name: &str,
    underlying_name: &str,
    app: T,
    file_size: usize,
    open: OpenFn,
) -> *mut T {
    let underlying_c = CString::new(underlying_name).expect("no NUL in a VFS name");
    // SAFETY: sqlite3_vfs_find takes a NUL-terminated name and returns a
    // registered VFS or NULL.
    let real = unsafe { ffi::sqlite3_vfs_find(underlying_c.as_ptr()) };
    assert!(!real.is_null(), "VFS {underlying_name} is not registered");
    let app = Box::into_raw(Box::new(app));
    // SAFETY: app is a fresh allocation whose first field is a ShimHead
    // (the caller's contract), so writing through the head pointer is in
    // bounds.
    unsafe { (*(app as *mut ShimHead)).underlying = real };
    // SAFETY: real is a registered VFS, read only.
    let (real_file_size, max_path) = unsafe { ((*real).szOsFile as usize, (*real).mxPathname) };
    let vfs = Box::new(ffi::sqlite3_vfs {
        iVersion: 2,
        szOsFile: c_int::try_from(file_size + real_file_size.next_multiple_of(8)).expect("small"),
        mxPathname: max_path,
        pNext: ptr::null_mut(),
        zName: CString::new(name).expect("no NUL in a VFS name").into_raw(),
        pAppData: app as *mut c_void,
        xOpen: Some(open),
        xDelete: Some(delete),
        xAccess: Some(access),
        xFullPathname: Some(full_pathname),
        xDlOpen: Some(dl_open),
        xDlError: Some(dl_error),
        xDlSym: Some(dl_sym),
        xDlClose: Some(dl_close),
        xRandomness: Some(randomness),
        xSleep: Some(sleep),
        xCurrentTime: Some(current_time),
        xGetLastError: Some(last_error),
        xCurrentTimeInt64: Some(current_time_int64),
        xSetSystemCall: None,
        xGetSystemCall: None,
        xNextSystemCall: None,
    });
    // SAFETY: the VFS struct, its name and its app data are leaked, so they
    // live as long as the process, as SQLite requires of a registered VFS.
    let rc = unsafe { ffi::sqlite3_vfs_register(Box::into_raw(vfs), 0) };
    assert_eq!(rc, ffi::SQLITE_OK, "registering VFS {name}");
    app
}

/// Opens the underlying file of a shim file: it lives right after the
/// shim's own struct of `own_size` bytes, inside the block SQLite allocated.
///
/// # Safety
/// `vfs` is a shim registered by [`register`] with the same `own_size`,
/// `file` the block SQLite allocated for it.
pub unsafe fn open_underlying(
    vfs: *mut ffi::sqlite3_vfs,
    own_size: usize,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> (c_int, *mut ffi::sqlite3_file) {
    // SAFETY: szOsFile of the shim reserved own_size plus the underlying
    // szOsFile, so the underlying file fits after the shim's struct.
    unsafe {
        let inner = (file as *mut u8).add(own_size) as *mut ffi::sqlite3_file;
        (*inner).pMethods = ptr::null();
        let real = underlying(vfs);
        let rc =
            ((*real).xOpen.expect("underlying VFS has xOpen"))(real, name, inner, flags, out_flags);
        (rc, inner)
    }
}

/// Calls a method of an underlying file.
macro_rules! inner_call {
    ($inner:expr, $method:ident $(, $arg:expr)*) => {{
        let inner = $inner;
        // SAFETY: inner is an open file of the underlying VFS (its
        // pMethods is set while the shim file is open), and the arguments
        // are those SQLite handed to the shim.
        unsafe { ((*(*inner).pMethods).$method.expect(stringify!($method)))(inner $(, $arg)*) }
    }};
}
pub(crate) use inner_call;
