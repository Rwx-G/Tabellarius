//! Sealed database pages (`vfs`, page format version 1): each input is a
//! whole database file, opened read-only through the encrypting VFS and
//! read page by page.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::vfs::{DatabaseFiles, read_everything};

fuzz_target!(|database: &[u8]| {
    let files = DatabaseFiles::write(database, None);
    read_everything(&files.open());
});
