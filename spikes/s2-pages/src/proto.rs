//! The prototypes behind one interface. A build carries the unencrypted
//! baseline and one encrypted prototype: the Rust VFS with
//! `--features bundled`, SQLite3MC with `--features mc`.
//!
//! Every connection goes through the observer (`s2-observe`), which only
//! counts unless the suite asks it to scan, so the baseline and the
//! encrypted prototype pay the same pass-through.

use std::ffi::c_int;
use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use libsqlite3_sys as ffi;
use rusqlite::{Connection, OpenFlags};

use crate::observe;

/// Test keys of the spike, never used for anything else.
pub const KEY_A: [u8; 32] = [0x41; 32];
pub const KEY_B: [u8; 32] = [0x42; 32];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    A,
    B,
    /// Key A at page-key generation 2 only: generation 1 is missing. The
    /// Rust VFS only; SQLite3MC has no key generations.
    #[cfg(feature = "bundled")]
    ALaterGeneration,
}

impl Key {
    fn bytes(self) -> &'static [u8; 32] {
        match self {
            Key::A => &KEY_A,
            #[cfg(feature = "bundled")]
            Key::ALaterGeneration => &KEY_A,
            Key::B => &KEY_B,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Journal {
    Wal,
    Delete,
}

impl Journal {
    pub fn name(self) -> &'static str {
        match self {
            Journal::Wal => "wal",
            Journal::Delete => "delete",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "wal" => Some(Journal::Wal),
            "delete" => Some(Journal::Delete),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Plain,
    #[cfg(feature = "bundled")]
    RustVfs,
    #[cfg(feature = "mc")]
    Mc,
}

#[cfg(feature = "bundled")]
pub const BUILD: &str = "rust-vfs";
#[cfg(feature = "mc")]
pub const BUILD: &str = "mc";

#[cfg(feature = "bundled")]
static ENCRYPTING: std::sync::OnceLock<[&'static crate::vfs::EncVfs; 3]> =
    std::sync::OnceLock::new();

#[cfg(feature = "mc")]
unsafe extern "C" {
    fn sqlite3mc_vfs_create(underlying: *const std::ffi::c_char, make_default: c_int) -> c_int;
}

/// Registers the observer and the encrypting VFS of this build, once.
pub fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        observe::register();
        #[cfg(feature = "bundled")]
        {
            let register = |key: Key, generation: u32, name: &str| {
                let cipher = crate::page::PageCipher::new(key.bytes(), "spike", generation);
                crate::vfs::register(name, observe::NAME, cipher)
            };
            let vfs = [
                register(Key::A, 1, "s2-enc-a"),
                register(Key::B, 1, "s2-enc-b"),
                register(Key::ALaterGeneration, 2, "s2-enc-a-gen2"),
            ];
            ENCRYPTING.set(vfs).ok().expect("set once");
        }
        #[cfg(feature = "mc")]
        {
            let name = std::ffi::CString::new(observe::NAME).expect("no NUL");
            // SAFETY: the observer is registered above; sqlite3mc_vfs_create
            // copies the name and registers multipleciphers-<name>.
            let rc = unsafe { sqlite3mc_vfs_create(name.as_ptr(), 0) };
            assert_eq!(rc, ffi::SQLITE_OK, "sqlite3mc_vfs_create");
        }
    });
}

#[cfg(feature = "bundled")]
pub fn rust_vfs_stats(key: Key) -> &'static crate::vfs::Stats {
    &ENCRYPTING.get().expect("setup() ran")[key as usize].stats
}

/// Runs a statement that may return rows (PRAGMA key does) and ignores them.
pub fn run(connection: &Connection, sql: &str) -> rusqlite::Result<()> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

impl Proto {
    pub fn all() -> Vec<Proto> {
        vec![
            Proto::Plain,
            #[cfg(feature = "bundled")]
            Proto::RustVfs,
            #[cfg(feature = "mc")]
            Proto::Mc,
        ]
    }

    pub fn encrypted() -> Proto {
        #[cfg(feature = "bundled")]
        return Proto::RustVfs;
        #[cfg(feature = "mc")]
        return Proto::Mc;
    }

    pub fn name(self) -> &'static str {
        match self {
            Proto::Plain => "plain",
            #[cfg(feature = "bundled")]
            Proto::RustVfs => "rust-vfs",
            #[cfg(feature = "mc")]
            Proto::Mc => "mc-chacha20",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Proto::all().into_iter().find(|proto| proto.name() == text)
    }

    pub fn is_encrypted(self) -> bool {
        self != Proto::Plain
    }

    fn vfs(self, key: Key) -> &'static str {
        match self {
            Proto::Plain => observe::NAME,
            #[cfg(feature = "bundled")]
            Proto::RustVfs => match key {
                Key::A => "s2-enc-a",
                Key::B => "s2-enc-b",
                Key::ALaterGeneration => "s2-enc-a-gen2",
            },
            #[cfg(feature = "mc")]
            Proto::Mc => {
                let _ = key;
                "multipleciphers-s2-observe"
            }
        }
    }

    /// Opens an existing or new database with `key`, `synchronous = FULL`.
    pub fn open(self, path: &Path, key: Key) -> rusqlite::Result<Connection> {
        setup();
        let connection =
            Connection::open_with_flags_and_vfs(path, OpenFlags::default(), self.vfs(key))?;
        #[cfg(feature = "mc")]
        if self == Proto::Mc {
            let hex: String = key
                .bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            run(&connection, "PRAGMA cipher = 'chacha20'")?;
            run(&connection, &format!("PRAGMA key = 'raw:{hex}'"))?;
        }
        let _ = key;
        connection.busy_timeout(Duration::from_secs(20))?;
        run(&connection, "PRAGMA synchronous = FULL")?;
        Ok(connection)
    }

    /// Creates a database: page size, reserved bytes for the Rust VFS, then
    /// the journal mode.
    pub fn create(self, path: &Path, key: Key, journal: Journal) -> rusqlite::Result<Connection> {
        let connection = self.open(path, key)?;
        run(&connection, "PRAGMA page_size = 4096")?;
        #[cfg(feature = "bundled")]
        if self == Proto::RustVfs {
            let mut reserve = crate::page::RESERVE as c_int;
            // SAFETY: the handle is an open connection; the file control
            // reads and writes the c_int it is given.
            let rc = unsafe {
                ffi::sqlite3_file_control(
                    connection.handle(),
                    c"main".as_ptr(),
                    ffi::SQLITE_FCNTL_RESERVE_BYTES,
                    (&mut reserve as *mut c_int).cast(),
                )
            };
            assert_eq!(rc, ffi::SQLITE_OK, "SQLITE_FCNTL_RESERVE_BYTES");
        }
        run(
            &connection,
            &format!("PRAGMA journal_mode = {}", journal.name()),
        )?;
        Ok(connection)
    }
}

/// The primary and extended result codes of an error, with SQLite's text.
pub fn error_code(error: &rusqlite::Error) -> String {
    match error {
        rusqlite::Error::SqliteFailure(failure, _) => {
            // SAFETY: sqlite3_errstr returns a static NUL-terminated string.
            let text =
                unsafe { std::ffi::CStr::from_ptr(ffi::sqlite3_errstr(failure.extended_code)) };
            format!("{} ({})", failure.extended_code, text.to_string_lossy())
        }
        other => format!("{other}"),
    }
}

/// Whether an error is a read error the matrix accepts: SQLITE_CORRUPT,
/// SQLITE_NOTADB or an SQLITE_IOERR family code.
pub fn is_read_error(error: &rusqlite::Error) -> bool {
    match error {
        rusqlite::Error::SqliteFailure(failure, _) => {
            let primary = failure.extended_code & 0xff;
            primary == ffi::SQLITE_CORRUPT
                || primary == ffi::SQLITE_NOTADB
                || primary == ffi::SQLITE_IOERR
        }
        _ => false,
    }
}
