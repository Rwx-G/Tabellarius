//! Which files the VFS opens. Pure, so Miri runs its tests.

use std::ffi::c_int;

use libsqlite3_sys as ffi;

use crate::error::RefusedFile;
use crate::layout::FileRole;

/// The `xOpen` file kinds other than the main database, its WAL and its
/// rollback journal. With `SQLITE_TEMP_STORE=3` SQLite keeps the temporary
/// ones in memory, and a super-journal only exists for a rollback-journal
/// transaction across databases, so none of them should reach the VFS.
const TEMPORARY_KINDS: c_int = ffi::SQLITE_OPEN_TEMP_DB
    | ffi::SQLITE_OPEN_TEMP_JOURNAL
    | ffi::SQLITE_OPEN_TRANSIENT_DB
    | ffi::SQLITE_OPEN_SUBJOURNAL
    | ffi::SQLITE_OPEN_SUPER_JOURNAL;

/// The role of a file SQLite asks to open with `flags`, or why it is
/// refused. A file without a name is a temporary file whatever its flags.
pub fn classify_open(flags: c_int, has_name: bool) -> Result<FileRole, RefusedFile> {
    if !has_name || flags & TEMPORARY_KINDS != 0 {
        return Err(RefusedFile::Temporary);
    }
    if flags & ffi::SQLITE_OPEN_MAIN_JOURNAL != 0 {
        return Err(RefusedFile::MainJournal);
    }
    if flags & ffi::SQLITE_OPEN_WAL != 0 {
        return Ok(FileRole::Wal);
    }
    if flags & ffi::SQLITE_OPEN_MAIN_DB != 0 {
        return Ok(FileRole::Database);
    }
    Err(RefusedFile::Temporary)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS: c_int = ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE;

    #[test]
    fn the_main_database_and_its_wal_are_opened() {
        assert_eq!(
            classify_open(ACCESS | ffi::SQLITE_OPEN_MAIN_DB, true),
            Ok(FileRole::Database)
        );
        assert_eq!(
            classify_open(ACCESS | ffi::SQLITE_OPEN_WAL, true),
            Ok(FileRole::Wal)
        );
    }

    #[test]
    fn a_rollback_journal_is_refused() {
        assert_eq!(
            classify_open(ACCESS | ffi::SQLITE_OPEN_MAIN_JOURNAL, true),
            Err(RefusedFile::MainJournal)
        );
    }

    #[test]
    fn every_temporary_kind_is_refused_with_or_without_a_name() {
        for bit in 0..c_int::BITS {
            let kind = 1 << bit;
            if kind & TEMPORARY_KINDS == 0 {
                continue;
            }
            for has_name in [true, false] {
                assert_eq!(
                    classify_open(ACCESS | kind, has_name),
                    Err(RefusedFile::Temporary),
                    "{kind:#x}"
                );
            }
        }
    }

    #[test]
    fn a_file_without_a_name_is_temporary_even_as_a_main_database() {
        assert_eq!(
            classify_open(ACCESS | ffi::SQLITE_OPEN_MAIN_DB, false),
            Err(RefusedFile::Temporary)
        );
    }

    #[test]
    fn flags_naming_no_file_kind_are_refused() {
        assert_eq!(classify_open(ACCESS, true), Err(RefusedFile::Temporary));
    }
}
