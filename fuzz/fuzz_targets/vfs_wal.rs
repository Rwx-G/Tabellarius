//! Sealed WAL frames (`vfs`): each input is the WAL of a fixed database
//! (`fixtures/wal-base.db`), read through the wal-index the VFS rebuilds,
//! then recovered by a read-write connection, which checkpoints it.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::vfs::{DatabaseFiles, read_everything};
use tabellarius_fuzz::{WAL_BASE_DATABASE, fixture};

fn base_database() -> &'static [u8] {
    static BASE: OnceLock<Vec<u8>> = OnceLock::new();
    BASE.get_or_init(|| fixture(WAL_BASE_DATABASE))
}

fuzz_target!(|wal: &[u8]| {
    let files = DatabaseFiles::write(base_database(), Some(wal));
    let database = files.open();
    read_everything(&database);
    if let Ok(connection) = database.connect() {
        let _ = connection.query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
            row.get::<_, i64>(0)
        });
    }
});
