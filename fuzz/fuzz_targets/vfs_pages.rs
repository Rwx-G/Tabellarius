//! Database pages after decryption (`vfs`, then SQLite): each input is a
//! plaintext page the fuzzer chooses, written over a page of a fixed
//! `notes` database through `sqlite_dbpage`, so the VFS seals it with the
//! fixture key into the database file or the WAL. The database is then
//! opened again and read through the VFS, so the code after decryption
//! (SQLite's page and b-tree parsing) sees arbitrary content.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::PageInput;
use tabellarius_fuzz::vfs::{checkpointed, notes_database, read_everything, sealed_page};

fn base_database() -> &'static [u8] {
    static BASE: OnceLock<Vec<u8>> = OnceLock::new();
    BASE.get_or_init(|| {
        let (base, wal) = notes_database();
        checkpointed(&base, &wal)
    })
}

fuzz_target!(|input: PageInput<'_>| {
    if let Ok(files) = sealed_page(base_database(), &input) {
        read_everything(&files.open());
    }
});
