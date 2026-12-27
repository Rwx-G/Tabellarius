//! Page encryption for every SQLite database of Tabellarius (layer L2,
//! AD-9 Pages and AD-15): a SQLite VFS over the unix VFS that seals each
//! page of the database file and of its WAL with AES-256-GCM-SIV, built
//! from the scheme of spike S2. This is the only crate with `unsafe` code
//! and the only one that calls SQLite's C interface directly; every
//! `unsafe` site is listed in `UNSAFE.md` beside this crate's manifest. For
//! that reason alone it also reads the state of the kernel's clock
//! ([`system_clock_is_synchronized`]).
//!
//! # Page format, version 1
//!
//! Pages are 4096 bytes and SQLite reserves the last 32 bytes of each one
//! for the seal:
//!
//! ```text
//! 0..4064     ciphertext of the page's first 4064 bytes
//! 4064..4080  AES-256-GCM-SIV tag
//! 4080..4092  nonce (96 bits, random, drawn from a nonce pool)
//! 4092        format, 0x01
//! 4093..4096  DEK generation, 24 bits big-endian
//! ```
//!
//! The associated data of a page is its format, generation, file role (0
//! the database file, 1 the WAL) and byte offset in that file, so a page
//! opens only in its own slot. Page 1 is sealed like every other page: the
//! database file has no SQLite header in clear. A page that does not open
//! fails the read with `SQLITE_IOERR_DATA` and SQLite gets zeros, never
//! the bytes it read; the typed reason is kept for the caller
//! ([`take_page_failure`], [`VfsError::page_failure`]). A page whose
//! reserved bytes are all zero was never written, and fails the same way.
//! One read is spared: SQLite's read of the database header at open (the
//! first 100 bytes of the file, before it looks at the WAL) sees an empty
//! file when page 1 does not authenticate and page 2 does (or, in a file
//! without a page 2, the WAL's first frame does), so a checkpoint torn
//! while writing page 1 recovers from the copy the WAL holds; page 1
//! itself is then read from the WAL, or fails like any page when the WAL
//! does not hold it. A wrong key fails page 2 and every frame as well,
//! and so still fails before the WAL is read.
//!
//! # WAL
//!
//! Databases run in WAL mode only, with `synchronous = FULL`. The 32-byte
//! WAL header stays in clear. Each frame header keeps its page number,
//! commit size and salts in clear, and its two checksum words are XORed
//! with the first 8 bytes of HMAC-SHA-256(frame mask key, frame offset ||
//! first 16 header bytes), so the checksum chain over plaintext pages is
//! not readable as such. The page of a frame binds, after the four fields
//! above, the whole 24-byte plaintext frame header in its associated
//! data: a frame header changed offline makes its page fail to open.
//!
//! When SQLite rebuilds the wal-index, a frame that fails is a torn tail,
//! read as zeros so recovery ends the WAL at the commit before it, when it
//! failed to authenticate or was never written and no frame that opens
//! follows a later commit frame that opens. Such a pair proves that the
//! commit was synced, and so every frame before it: the failure is then
//! damage, an error that keeps the WAL. A wrong key fails the database
//! file's pages, and a generation the database does not hold is always an
//! error.
//!
//! A commit that returns is on stable storage, and so is the directory that
//! names the WAL: a failure to sync either fails the commit. What such a
//! commit wrote may be whole all the same, and valid at the next start,
//! so after `SQLITE_IOERR_FSYNC` or `SQLITE_IOERR_DIR_FSYNC` the caller
//! does not know whether its transaction is there.
//!
//! What is deleted is overwritten with zeros in the transaction that deletes
//! it (`secure_delete`), in the pages that stay and in those that become
//! free: once a checkpoint has copied them, the database file no longer holds
//! it, with one exception. When SQLite moves a row to another page to make
//! room, it leaves a copy in the unused space of the page the row was in, and
//! deleting the row later does not overwrite that copy: it stays until the
//! space is used again or the page becomes free. The WAL keeps the older
//! frames until it is truncated or written over.
//!
//! The wal-index lives in process memory, shared by the connections of
//! the process; no `-shm` file is created.
//!
//! # Keys
//!
//! For each DEK generation the database holds, the page key is
//! `Dek::page_key` (HKDF label `SealLabel::PageEncryption`) and the frame
//! mask key `Dek::mac_key(MacLabel::WalFrameMask, ..)`, both derived from
//! the DEK and the database scope the caller gives, in `crypto`; no key
//! byte reaches this crate. Each page key counts its seals and refuses
//! every seal past its ceiling ([`OpenOptions::seal_ceiling`]), and the write fails with
//! [`PageFailure::SealCeilingReached`].
//!
//! # Rotation
//!
//! A database opens with every live generation of its owner's keyring and
//! seals under the newest. [`EncryptedDatabase::add_generation`] adds one:
//! checkpoints seal database pages under it at once, and
//! [`EncryptedDatabase::switch_to_newest`] makes it seal WAL frames from
//! the next WAL SQLite starts, so a WAL never mixes generations. Because
//! checkpoints use the newest generation, a switch still works when the
//! current page key reached its ceiling.
//! [`EncryptedDatabase::sweep_step`] rewrites old pages in small batches
//! through the `sqlite_dbpage` virtual table and reports the pages left per
//! generation; [`EncryptedDatabase::sweep_range`] does the same over one
//! range of pages at a time, so a pass over a large file never reads more
//! than one range per step. [`EncryptedDatabase::retire`] then drops a
//! generation that has none left, after a census of the whole file.
//!
//! # Files refused
//!
//! Only the database file and its WAL are opened. A rollback journal, a
//! temporary database or journal, a statement journal, a super-journal, a
//! main database opened without its keys, and a page 1 without 4096-byte
//! pages and 32 reserved bytes are refused with a SQLite error.
//!
//! This SQLite build reads `file:` URIs whatever the open flags, and a URI
//! can name another VFS, which would write in clear. So a database path
//! starting with `file:` is refused, and each connection gets an
//! authorizer that refuses `ATTACH` and `VACUUM INTO` of any file (an
//! empty name, an in-memory database, stays allowed; plain `VACUUM` uses
//! one). A caller that replaces that authorizer must call
//! [`refuse_attaching_files`] first in its own and deny what it denies.
//! Each connection is also defensive (`SQLITE_DBCONFIG_DEFENSIVE`):
//! `sqlite_dbpage`, `writable_schema` and `journal_mode = OFF` are out of
//! reach, except for the sweep's own step.
//!
//! SQLite is built for the whole workspace with `SQLITE_TEMP_STORE=3`
//! (`.cargo/config.toml`), so sorts, temporary tables and statement
//! journals stay in memory, with `SQLITE_ENABLE_DBPAGE_VTAB` for the
//! sweep, and with `SQLITE_DQS=0`, so a double-quoted word is always an
//! identifier and a misspelled name fails instead of reading as a string.
//! Cargo skips that file when run from outside the workspace, so the first
//! [`EncryptedDatabase::open`] checks each option and fails with
//! [`VfsError::SqliteBuild`] without one.
//!
//! # Precondition: one process per database
//!
//! The in-memory wal-index is only coherent between the connections of one
//! process. The caller must hold the data-directory lock of AD-30 before
//! opening any database; a second process opening the same database is
//! unsupported and can corrupt it.
//!
//! # What is not protected
//!
//! Freshness, at this layer. Pages authenticate under the database's key
//! and scope, not under a version: someone with offline write access can
//! put back an older sealed page in its own slot, an older copy of a whole
//! file, or an older WAL tail, and each opens. Deleting the WAL or cutting
//! it at a frame boundary drops committed transactions that were not
//! checkpointed, and changing the clear WAL header (its salts) makes
//! SQLite ignore the frames; both read as a shorter WAL. A change to any
//! frame of the last transaction in the WAL reads as a torn tail and drops
//! that transaction, since nothing on disk proves it was synced.
//!
//! The `store` crate sees most of these across databases (story 1.20, its
//! "Stale copies"): each database's op log head is recorded in another
//! database of the data directory, and a database found behind that record
//! is refused at open. A whole file, a WAL tail or a WAL header put back,
//! or a WAL deleted or cut, moves the head back with it once the rollback
//! spans the record granularity and the records were written. Left
//! unseen: a rollback inside that granularity, widened by any record the
//! recorder refused or left to a later commit; a rollback that undoes only
//! commits logging no op (journal rows, collection marks, seal
//! reservations, the wall-clock mark, the records themselves), which do
//! not move the head; a rollback of every database of the directory
//! together; and an older page put back in a file whose op log head it
//! leaves as it is (a data page spliced under a newer `sqlite_sequence`
//! page), which only a per-page version would catch.
//!
//! File sizes, the number of pages and which pages change on each write
//! are visible.
//!
//! The checksum mask depends on the frame offset and the clear header
//! fields only, so a frame rewritten in place under the same header
//! fields (SQLite rewriting checksums at a commit) reuses its mask: the
//! XOR of the old and new masked checksums is the XOR of the old and new
//! plaintext checksums.
//!
//! # Example
//!
//! ```no_run
//! use tabellarius_crypto::{KeyGeneration, KeyKind, Keyring, MasterKeys, WrappedKey};
//! use tabellarius_vfs::{EncryptedDatabase, OpenOptions};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let master_keys = MasterKeys::load_from_environment(&tabellarius_crypto::CredentialName::default())?;
//! let context = b"account 42 DEK";
//! let wrapped = master_keys.create_key(KeyKind::AccountDek, KeyGeneration::new(1)?, context)?;
//! let mut keyring = Keyring::new(KeyKind::AccountDek)?;
//! let stored = wrapped.to_bytes();
//! keyring.insert(master_keys.unwrap_dek(&WrappedKey::from_bytes(&stored)?, context)?)?;
//!
//! let database = EncryptedDatabase::open(
//!     "/var/lib/tabellarius/account-42.db",
//!     "account/42",
//!     &keyring,
//!     &OpenOptions::new(),
//! )?;
//! let connection = database.connect()?;
//! connection.execute_batch("CREATE TABLE IF NOT EXISTS notes(body TEXT)")?;
//! # Ok(())
//! # }
//! ```

#![deny(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]

mod blocks;
mod clock;
mod database;
mod error;
#[cfg(feature = "fault-injection")]
pub mod faults;
#[cfg(feature = "fault-injection")]
pub mod read_log;

/// Whether this build carries a test-only feature (`fault-injection`): the
/// binary refuses to start when it does (story 1.20).
pub const TEST_ONLY_FEATURES_ENABLED: bool = cfg!(feature = "fault-injection");
mod ffi;
mod file;
mod keys;
mod layout;
mod open_kind;
mod shm;
mod torn_tail;

pub use clock::system_clock_is_synchronized;
pub use database::{
    CountedRetirement, EncryptedDatabase, OpenOptions, RangeSweep, Retirement, SweepReport,
    refuse_attaching_files,
};
pub use error::{PageFailure, RefusedFile, VfsError, take_page_failure};
pub use layout::{FileRole, LayoutError, PAGE_SIZE};
pub use torn_tail::OpenFailure;
