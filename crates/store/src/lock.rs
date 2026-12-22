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
        if let Some(file) = self.file.take() {
            // Closing the descriptor is not enough while a process this one
            // is starting has a copy of it: the next open would be refused.
            // Should this fail, the lock still goes with the last copy.
            let _ = file.unlock();
        }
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

#[cfg(test)]
mod tests {
    use super::acquire;
    use crate::error::StoreError;
    use crate::test_support::{Scratch, on_pool};
    use crate::tree::running_user;

    /// A process this one starts has a copy of every descriptor between its
    /// fork and its exec, which stands for the one cloned here.
    #[test]
    fn the_lock_goes_with_its_holder_whoever_has_a_copy_of_its_descriptor() {
        let scratch = Scratch::new("lock-copy");
        let taken = || {
            let directory = scratch.path().to_owned();
            on_pool(move |pool| {
                let user = running_user(pool)?;
                acquire(pool, &directory, user)
            })
        };
        let (held, _released) = taken().expect("free");
        let copy = held.file.as_ref().expect("held").try_clone();
        assert!(matches!(taken(), Err(StoreError::Locked { .. })));
        drop(held);
        taken().expect("free again");
        drop(copy);
    }
}
