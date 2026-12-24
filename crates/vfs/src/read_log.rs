//! What the VFS reads of the files, for the tests of the crates above that
//! judge what a query costs a disk: unlike a time, that is the same whatever
//! else the machine does. Compiled only with the `fault-injection` feature,
//! which no release build enables.

use std::sync::{Mutex, PoisonError};

use crate::layout::FileRole;

/// One read of a file, whether the system held the bytes or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileRead {
    /// The database file or its WAL.
    pub role: FileRole,
    /// Where the read starts.
    pub offset: u64,
    /// The bytes asked for.
    pub len: usize,
}

static LOG: Mutex<Option<Vec<FileRead>>> = Mutex::new(None);

fn log() -> std::sync::MutexGuard<'static, Option<Vec<FileRead>>> {
    LOG.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Notes every read of a database of this process from now on.
pub fn start_read_log() {
    *log() = Some(Vec::new());
}

/// The reads since [`start_read_log`], in their order. No more are noted.
pub fn take_read_log() -> Vec<FileRead> {
    log().take().unwrap_or_default()
}

pub(crate) fn note(role: FileRole, offset: u64, len: usize) {
    if let Some(reads) = log().as_mut() {
        reads.push(FileRead { role, offset, len });
    }
}
