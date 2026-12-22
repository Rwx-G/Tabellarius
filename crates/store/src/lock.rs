//! The data-directory lock of AD-30: an exclusive, non-blocking OS lock on
//! `.lock`, held for the life of the open store.
//!
//! The lock is an open file description lock (`flock`, through
//! [`std::fs::File::try_lock`]), so a second open in the same process is
//! refused like one in another process, and the kernel drops it with the
//! last descriptor, whatever ends the process: a holder killed with SIGKILL
//! never blocks the next open, and there is no PID file to clean up.

use std::fs::{File, TryLockError};
use std::path::Path;

use tokio::sync::oneshot;

use crate::error::StoreError;
use crate::pool::OnPool;
use crate::tree::{FileAccess, LOCK_FILE, open_private_file};

/// The held lock. Dropping it releases the lock, then signals the
/// receiver [`acquire`] returned, so a caller can wait until the data
/// directory is free again.
pub(crate) struct DataDirectoryLock {
    file: Option<File>,
    released: Option<oneshot::Sender<()>>,
}

impl Drop for DataDirectoryLock {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(released) = self.released.take() {
            // Nobody waits when the store was dropped without `close`.
            let _ = released.send(());
        }
    }
}

/// Takes the lock of `data_directory` at once, or fails naming it.
/// `.lock` is checked like every file of the tree (a regular file of
/// `user`, closed to group and others) on the descriptor that is locked.
pub(crate) fn acquire(
    on_pool: &OnPool,
    data_directory: &Path,
    user: u32,
) -> Result<(DataDirectoryLock, oneshot::Receiver<()>), StoreError> {
    let path = data_directory.join(LOCK_FILE);
    let file = open_private_file(on_pool, &path, user, FileAccess::CreateOrOpen)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(StoreError::Locked {
                data_directory: data_directory.to_path_buf(),
            });
        }
        Err(TryLockError::Error(source)) => return Err(StoreError::io("lock", path)(source)),
    }
    let (released, on_release) = oneshot::channel();
    Ok((
        DataDirectoryLock {
            file: Some(file),
            released: Some(released),
        },
        on_release,
    ))
}
