//! Faults of the disk, for the tests of the crates above. Compiled only
//! with the `fault-injection` feature, which no release build enables.
//!
//! **A torn write**, for the durability loop of `store` (story 1.20): one
//! write to a database file or WAL, counted across every database of the
//! process, writes only a prefix of its bytes and never returns, as when
//! the power fails in the middle of it. The writing thread parks for good
//! after the prefix: the process is expected to be killed. Every other
//! thread runs on, so the kill that follows lands with the torn bytes on
//! disk and the write unfinished.
//!
//! **A sync that fails**, of one WAL, named by its path: what was written
//! stays in the file, as after a real one, whose bytes the kernel may have
//! written or not.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::layout::FileRole;

/// The writes left until the torn one, that one included; 0 when none is
/// armed.
static WRITES_LEFT: AtomicU64 = AtomicU64::new(0);
/// The armed tear.
static TEAR: Mutex<Option<Tear>> = Mutex::new(None);

/// The syncs that fail, each once.
static FAILING_SYNCS: Mutex<Vec<(PathBuf, WalSync)>> = Mutex::new(Vec::new());

/// What of a WAL is synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalSync {
    /// Its bytes.
    File,
    /// The directory that names it, once after it was opened.
    Directory,
}

/// Makes the next `sync` of the WAL at `wal` fail, the path SQLite knows it
/// by: absolute, without a symbolic link.
pub fn fail_sync(wal: &Path, sync: WalSync) {
    let mut failing = FAILING_SYNCS.lock().unwrap_or_else(PoisonError::into_inner);
    failing.push((wal.to_owned(), sync));
}

/// Whether this `sync` of the WAL at `wal` is one that fails.
pub(crate) fn sync_fails(wal: &Path, sync: WalSync) -> bool {
    let mut failing = FAILING_SYNCS.lock().unwrap_or_else(PoisonError::into_inner);
    let armed = failing
        .iter()
        .position(|(path, armed)| path == wal && *armed == sync);
    armed.map(|index| failing.swap_remove(index)).is_some()
}

#[derive(Clone, Copy)]
struct Tear {
    kept: u64,
    role: FileRole,
    torn: fn(FileRole),
}

/// Arms a torn write: the `nth` write from now to a file of `role` (every
/// database file, or every WAL) of this process writes
/// `1 + kept % (len - 1)` of its `len` bytes, so at least one byte and
/// never all of them, then calls `torn` and parks its thread for good. A
/// prefix that fails to reach the file is no tear: that write fails as it
/// would have. Arming again replaces a tear not yet made.
pub fn tear_write(nth: NonZeroU64, kept: u64, role: FileRole, torn: fn(FileRole)) {
    *TEAR.lock().unwrap_or_else(PoisonError::into_inner) = Some(Tear { kept, role, torn });
    WRITES_LEFT.store(nth.get(), Ordering::SeqCst);
}

/// The bytes a write of `len` bytes to a file of `role` keeps, when it is
/// the torn one.
pub(crate) fn torn_length(len: usize, role: FileRole) -> Option<usize> {
    if WRITES_LEFT.load(Ordering::SeqCst) == 0 {
        return None;
    }
    let armed = (*TEAR.lock().unwrap_or_else(PoisonError::into_inner))?;
    if armed.role != role {
        return None;
    }
    count_down(&WRITES_LEFT, armed, len)
}

/// Counts one write of `len` bytes down `writes_left`; the bytes it keeps
/// when it is the torn one. A write too short to tear spends the tear.
fn count_down(writes_left: &AtomicU64, tear: Tear, len: usize) -> Option<usize> {
    let previous = writes_left
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
            left.checked_sub(1)
        })
        .ok()?;
    if previous != 1 {
        return None;
    }
    let room = u64::try_from(len)
        .ok()?
        .checked_sub(1)
        .filter(|room| *room > 0)?;
    usize::try_from(1 + tear.kept % room).ok()
}

/// Reports the torn write, to a file of `role`, and parks the thread that
/// made it for good.
pub(crate) fn stop_after_tearing(role: FileRole) -> ! {
    let torn = TEAR
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .map(|tear| tear.torn);
    if let Some(torn) = torn {
        torn(role);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The process-wide tear is left alone: another test of this binary
    // writing a database would take it.
    #[test]
    fn only_the_nth_write_is_torn_and_it_keeps_part_of_its_bytes() {
        let tear = Tear {
            kept: 4100,
            role: FileRole::Wal,
            torn: |_| {},
        };
        let left = AtomicU64::new(3);
        assert_eq!(count_down(&left, tear, 4096), None);
        assert_eq!(count_down(&left, tear, 4096), None);
        assert_eq!(count_down(&left, tear, 4096), Some(1 + 4100 % 4095));
        assert_eq!(count_down(&left, tear, 4096), None, "spent");
        let left = AtomicU64::new(1);
        assert_eq!(
            count_down(&left, tear, 1),
            None,
            "a single byte cannot be torn"
        );
        assert_eq!(
            count_down(&left, tear, 32),
            None,
            "spent by the write it could not tear"
        );
    }
}
