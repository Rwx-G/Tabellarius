//! Errors of the crate. SQLite sees only its own result codes; the typed
//! reason behind a failed page is kept per thread (SQLite calls the VFS on
//! the thread that runs the statement) and attached when the `rusqlite`
//! error is converted into a [`VfsError`].

use std::cell::Cell;
use std::ffi::CStr;
use std::fmt;
use std::path::PathBuf;

use rusqlite::ErrorCode;
use tabellarius_crypto::{CryptoError, KeyGeneration};

use crate::layout::{FileRole, LayoutError};
use crate::torn_tail::OpenFailure;

impl fmt::Display for FileRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            FileRole::Database => "database file",
            FileRole::Wal => "WAL",
        })
    }
}

/// A file kind the VFS never opens: everything but the main database and
/// its WAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusedFile {
    /// A rollback journal: databases run in WAL mode only.
    MainJournal,
    /// A temporary database or its journal, a transient database, a
    /// statement journal or a super-journal; with `SQLITE_TEMP_STORE=3`
    /// SQLite keeps these in memory and never asks for one.
    Temporary,
    /// A main database opened outside [`crate::EncryptedDatabase::connect`],
    /// which has no keys: an `ATTACH` or a `VACUUM INTO` on a connection
    /// whose authorizer was replaced (the one `connect` installs refuses
    /// both before any file is opened).
    WithoutKeys,
    /// A main database already open in this process under other keys.
    OtherKeys,
    /// A WAL whose database is not open through this VFS.
    OrphanWal,
}

impl fmt::Display for RefusedFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            RefusedFile::MainJournal => "a rollback journal (databases run in WAL mode only)",
            RefusedFile::Temporary => "a temporary file",
            RefusedFile::WithoutKeys => "a database opened without its keys",
            RefusedFile::OtherKeys => "a database already open in this process under other keys",
            RefusedFile::OrphanWal => "a WAL whose database is not open",
        })
    }
}

/// Why the VFS failed a read, a write or an open. SQLite gets
/// `SQLITE_IOERR_DATA`, `SQLITE_IOERR_WRITE` or `SQLITE_CANTOPEN`, and
/// never page data that did not authenticate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PageFailure {
    /// A page did not authenticate: wrong key or scope, a page moved, a
    /// damaged byte, or a WAL frame header changed on disk.
    #[error("the page at byte {offset} of the {role} does not authenticate")]
    Authentication {
        /// The file the page was read from.
        role: FileRole,
        /// The page's byte offset in that file.
        offset: u64,
    },

    /// A page whose reserved bytes were never written, where a sealed page
    /// is expected.
    #[error("the page at byte {offset} of the {role} was never sealed")]
    Unwritten {
        /// The file the page was read from.
        role: FileRole,
        /// The page's byte offset in that file.
        offset: u64,
    },

    /// A page in a format this build does not read.
    #[error("the page at byte {offset} of the {role} has unknown format {format}")]
    UnknownFormat {
        /// The file the page was read from.
        role: FileRole,
        /// The page's byte offset in that file.
        offset: u64,
        /// The format byte found.
        format: u8,
    },

    /// A page sealed under a DEK generation the database was not opened
    /// with.
    #[error(
        "the page at byte {offset} of the {role} names DEK generation {generation}, which this database was not opened with"
    )]
    UnknownGeneration {
        /// The file the page was read from.
        role: FileRole,
        /// The page's byte offset in that file.
        offset: u64,
        /// The generation the page names.
        generation: u32,
    },

    /// A page sealed under a DEK generation retired from this database.
    #[error(
        "the page at byte {offset} of the {role} names DEK generation {generation}, which was retired"
    )]
    RetiredGeneration {
        /// The file the page was read from.
        role: FileRole,
        /// The page's byte offset in that file.
        offset: u64,
        /// The retired generation.
        generation: u32,
    },

    /// The page key of the current generation reached its seal ceiling:
    /// nothing more is written until a new DEK generation is switched to.
    #[error("the page key of DEK generation {generation} reached its ceiling of {ceiling} seals")]
    SealCeilingReached {
        /// The generation whose page key is exhausted.
        generation: u32,
        /// The ceiling.
        ceiling: u64,
    },

    /// Sealing failed in the cryptographic provider (random generator).
    #[error("sealing a page of the {role} failed in the cryptographic provider")]
    SealFailed {
        /// The file being written.
        role: FileRole,
    },

    /// A write that does not cover whole pages (and, in the WAL, whole
    /// frame headers): a seal covers a whole page.
    #[error("a write of {len} bytes at byte {offset} of the {role} does not cover whole pages")]
    PartialWrite {
        /// The file written.
        role: FileRole,
        /// The write's byte offset.
        offset: u64,
        /// The write's length.
        len: usize,
    },

    /// A WAL frame header rewritten alone over a frame whose page does not
    /// open; SQLite only rewrites the checksums of frames it wrote.
    #[error("the WAL frame at byte {offset} cannot be resealed under a new header: {failure}")]
    FrameRewrite {
        /// The frame's byte offset.
        offset: u64,
        /// Why its page did not open.
        failure: OpenFailure,
    },

    /// A page 1 without 4096-byte pages and 32 reserved bytes.
    #[error("page 1 does not have the sealed layout: {0}")]
    PageLayout(LayoutError),

    /// A file the VFS never opens.
    #[error("refused to open {0}")]
    RefusedFile(RefusedFile),
}

impl PageFailure {
    /// The failure of a page that did not open.
    pub(crate) fn of_open(failure: OpenFailure, role: FileRole, offset: u64) -> Self {
        match failure {
            OpenFailure::Authentication => PageFailure::Authentication { role, offset },
            OpenFailure::Unwritten => PageFailure::Unwritten { role, offset },
            OpenFailure::UnknownFormat(format) => PageFailure::UnknownFormat {
                role,
                offset,
                format,
            },
            OpenFailure::UnknownGeneration(generation) => PageFailure::UnknownGeneration {
                role,
                offset,
                generation,
            },
            OpenFailure::RetiredGeneration(generation) => PageFailure::RetiredGeneration {
                role,
                offset,
                generation,
            },
        }
    }
}

thread_local! {
    static LAST_FAILURE: Cell<Option<PageFailure>> = const { Cell::new(None) };
}

/// Records the reason of the result code the VFS is about to return.
pub(crate) fn record(failure: PageFailure) {
    LAST_FAILURE.with(|last| last.set(Some(failure)));
}

/// Forgets a recorded reason, so one SQLite swallowed is never attached
/// to a later, unrelated error. Called as each public entry point and
/// each `xOpen`, `xRead` and `xWrite` starts.
pub(crate) fn clear_page_failure() {
    LAST_FAILURE.with(|last| last.set(None));
}

/// Takes the reason of the last VFS failure on this thread, if any. A
/// caller running its own statements on a connection of an
/// [`crate::EncryptedDatabase`] calls it right after a failed statement;
/// [`VfsError`]'s conversion from a `rusqlite` error does it too.
pub fn take_page_failure() -> Option<PageFailure> {
    LAST_FAILURE.with(Cell::take)
}

/// Errors of the encrypted database API.
#[derive(Debug, thiserror::Error)]
pub enum VfsError {
    /// SQLite failed because the VFS refused a page or a file, for the
    /// reason given.
    #[error("{failure}")]
    Page {
        /// Why the VFS refused.
        failure: PageFailure,
        /// The SQLite error the statement returned.
        #[source]
        source: rusqlite::Error,
    },

    /// SQLite failed for a reason of its own.
    #[error(transparent)]
    Sqlite(rusqlite::Error),

    /// A working key could not be derived, or a keyring refused.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// A database needs at least one DEK generation.
    #[error("the keyring holds no DEK generation")]
    EmptyKeyring,

    /// The VFS could not be registered with SQLite.
    #[error("registering the encrypting VFS failed with SQLite code {0}")]
    Registration(i32),

    /// SQLite was built without an option the VFS relies on; the flags are
    /// in the workspace's `.cargo/config.toml`, which cargo skips when it
    /// runs from outside the workspace.
    #[error(
        "SQLite was built without SQLITE_{}; build with the LIBSQLITE3_FLAGS of .cargo/config.toml",
        .0.to_string_lossy()
    )]
    SqliteBuild(&'static CStr),

    /// A path SQLite would read as a URI (`file:`), whose parameters could
    /// pick another VFS and bypass encryption.
    #[error("{} would be read as a URI; give a plain file path", path.display())]
    UriPath {
        /// The path given.
        path: PathBuf,
    },

    /// The database is open in this process under other keys: one process
    /// opens one database through one [`crate::EncryptedDatabase`].
    #[error("{} is already open in this process under other keys", path.display())]
    OpenUnderOtherKeys {
        /// The database path.
        path: PathBuf,
    },

    /// SQLite did not switch the database to WAL mode.
    #[error("the database runs in journal mode {0}, not WAL")]
    NotWalMode(String),

    /// SQLite did not take the setting that overwrites what is deleted.
    #[error("the database keeps what is deleted in its pages: secure_delete is {0}")]
    KeepsDeleted(i64),

    /// A checkpoint could not finish because a connection still reads an
    /// older snapshot or writes; retry once it is done.
    #[error("the checkpoint could not finish while other connections read or write; retry")]
    CheckpointBusy,

    /// The connection given belongs to another database.
    #[error("the connection belongs to another database")]
    ForeignConnection,

    /// The DEK is of a generation the database already holds.
    #[error("DEK generation {0} is already live in this database")]
    GenerationAlreadyLive(KeyGeneration),

    /// A retired generation cannot come back.
    #[error("DEK generation {0} was retired from this database")]
    GenerationRetired(KeyGeneration),

    /// A generation given both as live (in the keyring) and as retired
    /// (in the open options).
    #[error("DEK generation {0} is in the keyring and listed as retired")]
    GenerationLiveAndRetired(KeyGeneration),

    /// A generation the database does not hold.
    #[error("DEK generation {0} is not live in this database")]
    GenerationNotLive(KeyGeneration),

    /// WAL frames are still sealed under this generation: switch to the
    /// newest one before retiring it.
    #[error("DEK generation {0} still seals WAL frames; switch to the newest generation first")]
    RetiringCurrentGeneration(KeyGeneration),

    /// Database pages are sealed under the newest generation: add a newer
    /// one before retiring it.
    #[error("DEK generation {0} is the newest; add a newer generation before retiring it")]
    RetiringNewestGeneration(KeyGeneration),

    /// Pages are still sealed under this generation; sweep first.
    #[error("{pages} pages are still sealed under DEK generation {generation}")]
    GenerationStillUsed {
        /// The generation.
        generation: KeyGeneration,
        /// Pages of the database file sealed under it.
        pages: u64,
    },
}

impl From<rusqlite::Error> for VfsError {
    fn from(error: rusqlite::Error) -> Self {
        let from_vfs = matches!(
            error.sqlite_error_code(),
            Some(ErrorCode::SystemIoFailure | ErrorCode::CannotOpen)
        );
        match take_page_failure() {
            Some(failure) if from_vfs => VfsError::Page {
                failure,
                source: error,
            },
            _ => VfsError::Sqlite(error),
        }
    }
}

impl VfsError {
    /// Whether a file could not grow because the disk is full.
    pub fn is_disk_full(&self) -> bool {
        let (VfsError::Sqlite(source) | VfsError::Page { source, .. }) = self else {
            return false;
        };
        source.sqlite_error_code() == Some(ErrorCode::DiskFull)
    }

    /// The typed reason the VFS gave, when it caused this error.
    pub fn page_failure(&self) -> Option<PageFailure> {
        match self {
            VfsError::Page { failure, .. } => Some(*failure),
            _ => None,
        }
    }
}
