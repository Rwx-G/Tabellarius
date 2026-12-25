//! The data directory tree (AD-4): what it holds, who owns it, and its
//! modes.

use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::error::StoreError;
use crate::pool::OnPool;
use crate::server_keys::temporary_beside;

/// The lock file held for the life of an open store (AD-30).
pub(crate) const LOCK_FILE: &str = ".lock";
/// The key file (AD-9).
pub(crate) const SERVER_KEYS: &str = "server.keys";
/// The directories of the tree, each after its parent.
pub(crate) const DIRECTORIES: [&str; 5] = ["queue", QUEUE_BLOBS, ACCOUNTS, SHADOW, SPOOL];
/// The directory of the sample of Shadow mode.
pub(crate) const SHADOW: &str = "shadow";
/// The directory of the messages of the sample.
pub(crate) const SHADOW_BLOBS: &str = "shadow/blobs";
/// The directory of the messages on their way in (AD-8).
pub(crate) const SPOOL: &str = "spool";
/// The directory of the queue blobs (AD-8).
pub(crate) const QUEUE_BLOBS: &str = "queue/blobs";
/// The directory of an account's blobs, in the account's directory.
pub(crate) const ACCOUNT_BLOBS: &str = "blobs";
/// The directory holding one directory per account.
pub(crate) const ACCOUNTS: &str = "accounts";
/// Mode of every directory the store creates.
pub(crate) const DIRECTORY_MODE: u32 = 0o700;
/// Mode of every file the store creates.
pub(crate) const FILE_MODE: u32 = 0o600;
/// Permission bits that let group or others read or write.
const GROUP_OR_OTHERS_READ_WRITE: u32 = 0o066;

/// Linux `O_NOFOLLOW`, which the standard library does not name and whose
/// value depends on the architecture; a unit test proves it refuses a link
/// on the architecture it runs on.
#[cfg(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64"
))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)))]
const O_NOFOLLOW: i32 = 0o400_000;

const PROC_STATUS: &str = "/proc/self/status";

/// What an existing directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectoryKind {
    /// Empty, or left by a first open that stopped before `server.keys`
    /// existed (only `.lock` and the `server.keys` temporary file).
    Fresh,
    /// It holds `server.keys`.
    DataDirectory,
}

/// How [`open_private_file`] opens a file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileAccess {
    /// Read an existing file.
    Read,
    /// Read and write it, creating it with mode 0600 when missing.
    CreateOrOpen,
}

/// The effective uid of this process, from `/proc/self/status` (Linux
/// only; the standard library has no call for it and the crate adds no
/// dependency).
pub(crate) fn running_user(_on_pool: &OnPool) -> Result<u32, StoreError> {
    let status = fs::read_to_string(PROC_STATUS).map_err(StoreError::io("read", PROC_STATUS))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|effective| effective.parse().ok())
        .ok_or(StoreError::RunningUser)
}

/// Fails unless `path` belongs to `user`.
pub(crate) fn check_owner(path: &Path, metadata: &Metadata, user: u32) -> Result<(), StoreError> {
    if metadata.uid() != user {
        return Err(StoreError::NotOwned {
            path: path.to_path_buf(),
            owner: metadata.uid(),
            user,
        });
    }
    Ok(())
}

/// Fails when group or others may read or write `path`.
pub(crate) fn check_private(path: &Path, metadata: &Metadata) -> Result<(), StoreError> {
    if metadata.mode() & GROUP_OR_OTHERS_READ_WRITE != 0 {
        return Err(StoreError::Permissions {
            path: path.to_path_buf(),
            mode: metadata.mode() & 0o7777,
        });
    }
    Ok(())
}

/// Checks the data directory and tells what it is: owned by `user`,
/// private when it already is a data directory, and either fresh or a data
/// directory. A directory with other entries and no `server.keys` is
/// refused, and nothing is created in it.
pub(crate) fn inspect(
    _on_pool: &OnPool,
    data_directory: &Path,
    user: u32,
) -> Result<DirectoryKind, StoreError> {
    let metadata =
        fs::metadata(data_directory).map_err(StoreError::io("inspect", data_directory))?;
    if !metadata.is_dir() {
        return Err(StoreError::NotADirectory {
            path: data_directory.to_path_buf(),
        });
    }
    check_owner(data_directory, &metadata, user)?;
    let leftovers = [
        LOCK_FILE.to_owned(),
        temporary_beside(Path::new(SERVER_KEYS))
            .to_string_lossy()
            .into_owned(),
    ];
    let mut names = Vec::new();
    for entry in fs::read_dir(data_directory).map_err(StoreError::io("list", data_directory))? {
        names.push(
            entry
                .map_err(StoreError::io("list", data_directory))?
                .file_name(),
        );
    }
    if names.iter().any(|name| name == SERVER_KEYS) {
        check_private(data_directory, &metadata)?;
        return Ok(DirectoryKind::DataDirectory);
    }
    if names
        .iter()
        .all(|name| leftovers.iter().any(|leftover| name == leftover.as_str()))
    {
        return Ok(DirectoryKind::Fresh);
    }
    Err(StoreError::ForeignDirectory {
        path: data_directory.to_path_buf(),
    })
}

/// Makes a fresh data directory private before anything is written in it.
pub(crate) fn make_private(_on_pool: &OnPool, data_directory: &Path) -> Result<(), StoreError> {
    fs::set_permissions(data_directory, fs::Permissions::from_mode(DIRECTORY_MODE))
        .map_err(StoreError::io("set the mode of", data_directory))
}

/// Creates the directories of the tree that are missing, mode 0700, and
/// checks the others like the data directory: directories (a link is
/// not), owned by `user`, closed to group and others.
pub(crate) fn ensure_directories(
    on_pool: &OnPool,
    data_directory: &Path,
    user: u32,
) -> Result<(), StoreError> {
    for name in DIRECTORIES {
        ensure_directory(on_pool, &data_directory.join(name), user)?;
    }
    Ok(())
}

/// Creates the directory at `path` private (mode 0700), or checks that
/// the one there is a directory of `user` closed to group and others.
pub(crate) fn ensure_directory(
    _on_pool: &OnPool,
    path: &Path,
    user: u32,
) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            check_owner(path, &metadata, user)?;
            check_private(path, &metadata)
        }
        Ok(_) => Err(StoreError::NotADirectory {
            path: path.to_path_buf(),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new()
            .mode(DIRECTORY_MODE)
            .create(path)
            .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(DIRECTORY_MODE)))
            .map_err(StoreError::io("create", path)),
        Err(error) => Err(StoreError::io("inspect", path)(error)),
    }
}

/// [`ensure_directory`], and when it creates the directory, fsyncs it and
/// its parent, so the new entry survives a power cut (AD-8). Another
/// thread creating it at the same time is not an error. Returns whether
/// this call created it.
pub(crate) fn ensure_synced_directory(
    on_pool: &OnPool,
    path: &Path,
    user: u32,
) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => return ensure_directory(on_pool, path, user).map(|()| false),
    }
    match fs::DirBuilder::new().mode(DIRECTORY_MODE).create(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return ensure_directory(on_pool, path, user).map(|()| false);
        }
        created => created.map_err(StoreError::io("create", path))?,
    }
    fs::set_permissions(path, fs::Permissions::from_mode(DIRECTORY_MODE))
        .map_err(StoreError::io("set the mode of", path))?;
    sync_directory(on_pool, path)?;
    if let Some(parent) = path.parent() {
        sync_directory(on_pool, parent)?;
    }
    Ok(true)
}

/// Fsyncs the directory at `path`, so the entries created, renamed or
/// removed in it are durable.
pub(crate) fn sync_directory(_on_pool: &OnPool, path: &Path) -> Result<(), StoreError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(StoreError::io("sync the directory", path))
}

/// Opens the file at `path` without following a link (`O_NOFOLLOW`) and
/// checks the file it opened, so nothing can swap the path between the
/// check and the open: a regular file of `user` that group and others can
/// neither read nor write. With [`FileAccess::CreateOrOpen`] a missing file
/// is created exclusively with mode 0600, whatever the umask.
pub(crate) fn open_private_file(
    _on_pool: &OnPool,
    path: &Path,
    user: u32,
    access: FileAccess,
) -> Result<File, StoreError> {
    let mut options = fs::OpenOptions::new();
    options.read(true).custom_flags(O_NOFOLLOW);
    if access == FileAccess::CreateOrOpen {
        options.write(true);
        match options.clone().create_new(true).mode(FILE_MODE).open(path) {
            Ok(file) => {
                file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
                    .map_err(StoreError::io("set the mode of", path))?;
                return Ok(file);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(StoreError::io("create", path)(error)),
        }
    }
    let file = options.open(path).map_err(|error| {
        let is_link =
            fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink());
        if is_link {
            StoreError::NotARegularFile {
                path: path.to_path_buf(),
            }
        } else {
            StoreError::io("open", path)(error)
        }
    })?;
    let metadata = file.metadata().map_err(StoreError::io("inspect", path))?;
    if !metadata.is_file() {
        return Err(StoreError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    check_owner(path, &metadata, user)?;
    check_private(path, &metadata)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::test_support::{Scratch, on_pool};

    #[test]
    fn o_nofollow_refuses_a_link_and_opens_a_file() {
        let scratch = Scratch::new("nofollow");
        let file = scratch.path().join("file");
        let link = scratch.path().join("link");
        fs::write(&file, b"").expect("file");
        symlink(&file, &link).expect("link");
        let open = |path: &Path| {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(path)
        };
        assert!(open(&file).is_ok());
        assert!(open(&link).is_err(), "O_NOFOLLOW followed a link");
        let user = on_pool(running_user).expect("uid");
        let planted = link.clone();
        let refused =
            on_pool(move |pool| open_private_file(pool, &planted, user, FileAccess::CreateOrOpen));
        assert!(matches!(refused, Err(StoreError::NotARegularFile { path }) if path == link));
    }
}
