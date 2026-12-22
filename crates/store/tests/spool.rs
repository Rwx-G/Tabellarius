//! The spool of an open store: what the start removes, and a disk that
//! fills up while a message comes in.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use tabellarius_store::{Store, StoreError};
use tabellarius_types::limits::SPOOL_MEMORY_PER_MESSAGE_BYTES;

use common::{Fixture, names};

/// The environment variable naming a size-capped file system;
/// `scripts/check.sh` mounts one.
const SMALL_FS: &str = "TABELLARIUS_SMALL_FS";
/// Set by `scripts/check.sh` so the full-disk test fails, rather than
/// skips, without [`SMALL_FS`]; the `CI` variable has the same effect.
const REQUIRE_SMALL_FS: &str = "TABELLARIUS_REQUIRE_SMALL_FS";

#[test]
fn the_open_removes_what_a_stopped_process_left_in_the_spool() {
    let fixture = Fixture::new("spool-sweep");
    fixture.close(fixture.open().expect("a new data directory"));
    let spool = fixture.path("spool");
    let kept = fixture.root().join("kept");
    fs::write(&kept, "not of the spool").expect("written");
    fs::write(spool.join("abc"), "left").expect("written");
    fs::create_dir(spool.join("directory")).expect("made");
    fs::write(spool.join("directory/file"), "left").expect("written");
    symlink(&kept, spool.join("link")).expect("linked");

    let store = fixture.open().expect("opened");
    assert_eq!(names(&spool), Vec::<String>::new());
    assert_eq!(fs::read(&kept).expect("still there"), b"not of the spool");
    fixture.close(store);
}

/// Takes every byte left on the file system of `directory`.
fn fill(directory: &Path) -> PathBuf {
    let filler = directory.join("filler");
    let mut file = fs::File::create(&filler).expect("filler");
    for size in [64 * 1024, 1] {
        let block = vec![0u8; size];
        loop {
            match file.write(&block) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::StorageFull => break,
                Err(error) => panic!("filling failed: {error}"),
            }
        }
    }
    filler
}

#[test]
fn a_full_disk_loses_the_message_that_needs_it_and_no_other() {
    let Some(small_fs) = std::env::var_os(SMALL_FS) else {
        let required =
            std::env::var_os(REQUIRE_SMALL_FS).is_some() || std::env::var_os("CI").is_some();
        assert!(
            !required,
            "{SMALL_FS} must name a size-capped file system: scripts/check.sh mounts one"
        );
        eprintln!("skipped: {SMALL_FS} is not set; scripts/check.sh runs this test");
        return;
    };
    let base = PathBuf::from(small_fs).join(format!("spool-full-disk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let data = base.join("data");
    fs::create_dir_all(&data).expect("a directory on the small file system");
    let fixture = Fixture::new("spool-full-disk");
    let opening = Store::open(
        &data,
        fixture.keys(&[1]),
        common::registry(),
        common::clock(),
    );
    let store = fixture.runtime.block_on(opening).expect("opened");
    let spool = store.spool().clone();
    let large = vec![b'x'; 2 * SPOOL_MEMORY_PER_MESSAGE_BYTES];

    fixture.runtime.block_on(async {
        let mut small = spool.receive();
        small.append(b"in memory").await.expect("taken");
        let filler = fill(&base);
        let mut refused = spool.receive();
        let error = refused.append(&large).await.expect_err("no space left");
        assert!(error.is_disk_full(), "{error:?}");
        assert!(matches!(
            refused.append(b"more").await,
            Err(StoreError::SpoolMessageLost)
        ));

        small.append(b", still").await.expect("taken");
        let small = small.finish().await.expect("received");
        let mut read = String::new();
        small.reader().read_to_string(&mut read).expect("read");
        assert_eq!(read, "in memory, still");

        fs::remove_file(filler).expect("space back");
        let mut taken = spool.receive();
        taken.append(&large).await.expect("there is space");
        let taken = taken.finish().await.expect("received");
        assert_eq!(taken.size(), large.len());
        taken.discard().await.expect("removed");
    });
    fixture.close(store);
    assert_eq!(names(&data.join("spool")), Vec::<String>::new());
    let _ = fs::remove_dir_all(&base);
}
