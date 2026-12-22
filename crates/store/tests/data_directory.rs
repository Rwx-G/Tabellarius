//! The story 1.10 matrix through the public API: the AD-4 tree and its
//! modes, reopening, the lock against a second opener in this process and
//! in another one, a holder killed with SIGKILL, foreign directories,
//! permissions and links, a damaged `server.keys`, another KEK set, the
//! AD-9 scan of `global.db`, and the read connections. The under-count
//! guarantee after a crash needs writes, so it is tested in `src/tests.rs`.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, chown, symlink};

use rusqlite::types::ValueRef;
use tabellarius_crypto::{KekGeneration, KeyGeneration, WRAPPED_KEY_LEN};
use tabellarius_store::{
    DatabaseName, MIN_READER_VERSION, SCHEMA_VERSION, SEAL_RESERVATION, ServerKeysError, Store,
    StoreError, Versions,
};

use common::{
    CHILD_REPORT, CHILD_ROLE, Fixture, child_setup, error_of, mode, names, running_user, set_mode,
    snapshot,
};

const TREE_DIRECTORIES: [&str; 5] = ["queue", "queue/blobs", "accounts", "shadow", "spool"];
const TREE_FILES: [&str; 4] = [".lock", "server.keys", "global.db", "queue.db"];

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("a 24-bit generation")
}

/// The child process of the lock tests, started by `Fixture::child`; a
/// plain test run finds no role and returns at once.
#[test]
fn child_process() {
    let Ok(role) = std::env::var(CHILD_ROLE) else {
        return;
    };
    let (data, keys) = child_setup();
    let runtime = common::runtime();
    let opened = runtime.block_on(Store::open(data, keys, common::registry(), common::clock()));
    let mut stdout = std::io::stdout();
    match (role.as_str(), opened) {
        ("hold", Ok(store)) => {
            let reserved = store
                .page_key_state(DatabaseName::Global)
                .expect("state")
                .seals_reserved[&generation(1)];
            writeln!(stdout, "{CHILD_REPORT}held {reserved}").expect("report");
            stdout.flush().expect("flush");
            loop {
                std::thread::park();
            }
        }
        ("try", Err(error @ StoreError::Locked { .. })) => {
            writeln!(stdout, "{CHILD_REPORT}locked: {error}").expect("report");
            stdout.flush().expect("flush");
            // Exit before the harness writes to a pipe nobody reads.
            std::process::exit(0);
        }
        (role, outcome) => {
            writeln!(
                stdout,
                "{CHILD_REPORT}unexpected for {role}: {:?}",
                outcome.err()
            )
            .expect("report");
            stdout.flush().expect("flush");
            std::process::exit(2);
        }
    }
}

#[test]
fn an_empty_directory_gets_the_tree_with_private_modes() {
    let fixture = Fixture::new("tree");
    set_mode(&fixture.data(), 0o755);
    let store = fixture.open().expect("opened");
    assert_eq!(mode(&fixture.data()), 0o700);
    for directory in TREE_DIRECTORIES {
        let path = fixture.path(directory);
        assert!(path.is_dir(), "{directory}");
        assert_eq!(mode(&path), 0o700, "{directory}");
    }
    for file in TREE_FILES {
        let path = fixture.path(file);
        assert!(path.is_file(), "{file}");
        assert_eq!(mode(&path), 0o600, "{file}");
    }
    for name in names(&fixture.data()) {
        let path = fixture.path(&name);
        assert_eq!(fs::metadata(&path).expect("metadata").uid(), running_user());
        if name.ends_with("-wal") {
            assert_eq!(mode(&path), 0o600, "{name}");
        }
    }
    assert!(
        fs::read(fixture.path("server.keys"))
            .expect("server.keys")
            .starts_with(b"TABKEYS\0")
    );
    for name in DatabaseName::SERVER {
        assert_eq!(
            store.versions(name).expect("versions"),
            Versions {
                schema_version: SCHEMA_VERSION,
                min_reader_version: MIN_READER_VERSION
            }
        );
        let state = store.page_key_state(name).expect("state");
        assert_eq!(
            state.seals_made.keys().copied().collect::<Vec<_>>(),
            vec![generation(1)]
        );
        assert!(state.retired.is_empty());
    }
    fixture.close(store);
}

#[test]
fn a_reopened_store_keeps_its_keys_databases_and_page_key_state() {
    let fixture = Fixture::new("reopen");
    let store = fixture.open().expect("opened");
    let lookup = store.lookup_key().sign(b"a permanent record");
    let server_keys = fs::read(fixture.path("server.keys")).expect("server.keys");
    let before: Vec<_> = DatabaseName::SERVER
        .into_iter()
        .map(|name| store.page_key_state(name).expect("state"))
        .collect();
    fixture.close(store);

    let store = fixture.open().expect("reopened");
    assert_eq!(store.lookup_key().sign(b"a permanent record"), lookup);
    assert_eq!(
        fs::read(fixture.path("server.keys")).expect("server.keys"),
        server_keys
    );
    for (name, before) in DatabaseName::SERVER.into_iter().zip(before) {
        let after = store.page_key_state(name).expect("state");
        let (made_before, made_after) = (
            before.seals_made[&generation(1)],
            after.seals_made[&generation(1)],
        );
        assert!(
            made_after >= made_before,
            "{name:?}: {before:?} then {after:?}"
        );
        assert!(
            made_after < made_before + SEAL_RESERVATION / 2,
            "{name:?}: a clean close spent a reservation: {before:?} then {after:?}"
        );
    }
    fixture.close(store);
}

#[test]
fn a_second_open_in_this_process_fails_at_once_naming_the_lock() {
    let fixture = Fixture::new("second-open");
    let store = fixture.open().expect("opened");
    let error = error_of(fixture.open());
    assert!(
        matches!(&error, StoreError::Locked { data_directory } if *data_directory == fixture.data())
    );
    let message = error.to_string();
    assert!(
        message.contains(&fixture.data().display().to_string()),
        "{message}"
    );
    assert!(message.contains(".lock"), "{message}");
    fixture.close(store);
    fixture.close(fixture.open().expect("opened once the lock is free"));
}

#[test]
fn a_second_process_fails_at_once_while_the_lock_is_held() {
    let fixture = Fixture::new("second-process");
    let store = fixture.open().expect("opened");
    let (mut child, line) = fixture.child("try");
    let status = child.wait().expect("child ended");
    assert!(status.success(), "child: {line}");
    assert!(line.starts_with("locked: "), "{line}");
    assert!(line.contains(".lock"), "{line}");
    fixture.close(store);
}

#[test]
fn a_holder_killed_with_sigkill_never_blocks_the_next_open() {
    let fixture = Fixture::new("killed");
    fixture.close(fixture.open().expect("set up"));
    let (mut child, line) = fixture.child("hold");
    let reserved: u64 = line
        .strip_prefix("held ")
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("child: {line}"));
    assert!(matches!(fixture.open(), Err(StoreError::Locked { .. })));
    // `Child::kill` sends SIGKILL on Unix.
    child.kill().expect("child killed");
    child.wait().expect("child reaped");

    let store = fixture.open().expect("opened after the holder was killed");
    let made = store
        .page_key_state(DatabaseName::Global)
        .expect("state")
        .seals_made[&generation(1)];
    assert!(
        made >= reserved,
        "count {made} below the killed holder's reservation {reserved}"
    );
    fixture.close(store);
}

#[test]
fn a_foreign_directory_is_refused_and_nothing_is_created() {
    let fixture = Fixture::new("foreign");
    fs::write(fixture.path("notes.txt"), b"not a data directory").expect("a foreign file");
    let error = error_of(fixture.open());
    assert!(matches!(&error, StoreError::ForeignDirectory { path } if *path == fixture.data()));
    assert!(
        error
            .to_string()
            .contains(&fixture.data().display().to_string())
    );
    assert_eq!(names(&fixture.data()), vec!["notes.txt".to_owned()]);
}

#[test]
fn what_an_interrupted_first_open_leaves_still_opens() {
    let fixture = Fixture::new("leftovers");
    // Left by a store, so with its modes.
    for (name, bytes) in [(".lock", &b""[..]), ("server.keys.tmp", b"half written")] {
        fs::write(fixture.path(name), bytes).expect("a leftover");
        set_mode(&fixture.path(name), 0o600);
    }
    fixture.close(fixture.open().expect("opened"));
    assert!(!fixture.path("server.keys.tmp").exists());
}

#[test]
fn a_data_directory_or_server_keys_open_to_others_is_refused_naming_the_mode() {
    let fixture = Fixture::new("modes");
    fixture.close(fixture.open().expect("set up"));
    for (target, refused_mode) in [
        (fixture.data(), 0o755),
        (fixture.data(), 0o720),
        (fixture.path("server.keys"), 0o644),
        (fixture.path("server.keys"), 0o602),
    ] {
        let kept = mode(&target);
        set_mode(&target, refused_mode);
        let error = error_of(fixture.open());
        assert!(
            matches!(&error, StoreError::Permissions { path, mode } if *path == target && *mode == refused_mode),
            "{error}"
        );
        let message = error.to_string();
        assert!(
            message.contains(&format!("{refused_mode:04o}")),
            "{message}"
        );
        assert!(message.contains(&target.display().to_string()), "{message}");
        set_mode(&target, kept);
    }
    fixture.close(fixture.open().expect("opened with the modes restored"));
}

#[test]
fn a_data_directory_or_server_keys_of_another_user_is_refused() {
    if running_user() != 0 {
        // Giving a file away needs root; the CI container runs as root.
        eprintln!("skipped: changing a file's owner needs root");
        return;
    }
    let fixture = Fixture::new("owners");
    fixture.close(fixture.open().expect("set up"));
    let stranger = 4242;
    for target in [fixture.path("server.keys"), fixture.data()] {
        chown(&target, Some(stranger), None).expect("owner changed");
        let error = error_of(fixture.open());
        assert!(
            matches!(&error, StoreError::NotOwned { path, owner, user } if *path == target && *owner == stranger && *user == 0),
            "{error}"
        );
        chown(&target, Some(0), None).expect("owner restored");
    }
}

#[test]
fn another_kek_set_is_refused_naming_the_generations_and_modifies_nothing() {
    let fixture = Fixture::new("other-kek");
    fixture.close(fixture.open().expect("set up"));
    let before = snapshot(&fixture.data());
    let error = error_of(fixture.open_with(&[2]));
    assert!(
        matches!(
            &error,
            StoreError::ServerKeys { source: ServerKeysError::NoLoadedKekGeneration { needed }, .. }
                if *needed == [KekGeneration::new(1)]
        ),
        "{error}"
    );
    assert!(error.to_string().contains("KEK generation 1"), "{error}");
    assert_eq!(snapshot(&fixture.data()), before, "a file changed");
}

#[test]
fn global_db_holds_no_server_dek_material() {
    let fixture = Fixture::new("ad9");
    let store = fixture.open().expect("opened");
    let server_keys = fs::read(fixture.path("server.keys")).expect("server.keys");
    // Any run of `PROBE_LEN` bytes of the file: a wrapped key, its nonce
    // or its sealed key found whole or in part is a finding.
    const PROBE_LEN: usize = 12;
    let needles: Vec<Vec<u8>> = server_keys.windows(PROBE_LEN).map(<[u8]>::to_vec).collect();
    assert!(
        server_keys.len() > 2 * WRAPPED_KEY_LEN,
        "no keys to look for"
    );
    let findings = fixture
        .runtime
        .block_on(store.read(DatabaseName::Global, move |connection| {
            let tables: Vec<String> = connection
                .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let mut findings = Vec::new();
            let mut values = 0;
            for table in tables.iter().map(String::as_str).chain(["sqlite_schema"]) {
                let mut statement = connection.prepare(&format!("SELECT * FROM \"{table}\""))?;
                let columns = statement.column_count();
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    for column in 0..columns {
                        values += 1;
                        let bytes = match row.get_ref(column)? {
                            ValueRef::Text(bytes) | ValueRef::Blob(bytes) => bytes.to_vec(),
                            _ => continue,
                        };
                        if needles.iter().any(|needle| {
                            bytes.windows(needle.len()).any(|window| window == needle)
                        }) {
                            findings.push(format!("{table}: server.keys material"));
                        }
                        // A 256-bit key needs 32 bytes; only the schema's
                        // own SQL text is that long.
                        if table != "sqlite_schema" && bytes.len() >= 32 {
                            findings.push(format!("{table}: a value of {} bytes", bytes.len()));
                        }
                    }
                }
            }
            Ok((tables, values, findings))
        }))
        .expect("scanned");
    let (tables, values, findings) = findings;
    assert!(!tables.is_empty() && values > 0, "nothing was scanned");
    assert!(findings.is_empty(), "{findings:?}");
    fixture.close(store);
}

#[test]
fn read_connections_are_query_only_with_the_budgeted_cache() {
    let fixture = Fixture::new("readers");
    let store = fixture.open().expect("opened");
    let expected =
        -i64::try_from(tabellarius_types::limits::SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION / 1024)
            .expect("cache size");
    for name in DatabaseName::SERVER {
        let (cache_size, query_only, write) = fixture
            .runtime
            .block_on(store.read(name, |connection| {
                let cache_size: i64 =
                    connection.pragma_query_value(None, "cache_size", |row| row.get(0))?;
                let query_only: i64 =
                    connection.pragma_query_value(None, "query_only", |row| row.get(0))?;
                let write = connection
                    .execute("UPDATE store_versions SET schema_version = 99", [])
                    .is_err();
                Ok((cache_size, query_only, write))
            }))
            .expect("read");
        assert_eq!(cache_size, expected, "{name:?}");
        assert_eq!(query_only, 1, "{name:?}");
        assert!(write, "{name:?}: a read connection wrote");
    }
    fixture.close(store);
}

#[test]
fn a_missing_tree_directory_is_created_again() {
    let fixture = Fixture::new("missing-directory");
    fixture.close(fixture.open().expect("set up"));
    fs::remove_dir(fixture.path("spool")).expect("spool removed");
    fixture.close(fixture.open().expect("reopened"));
    assert!(fixture.path("spool").is_dir());
    assert_eq!(mode(&fixture.path("spool")), 0o700);
}

#[test]
fn a_tree_entry_of_the_wrong_type_is_refused() {
    let fixture = Fixture::new("wrong-type");
    fixture.close(fixture.open().expect("set up"));
    fs::remove_dir(fixture.path("shadow")).expect("shadow removed");
    fs::write(fixture.path("shadow"), b"").expect("a file in its place");
    assert!(matches!(
        error_of(fixture.open()),
        StoreError::NotADirectory { path } if path == fixture.path("shadow")
    ));
}

#[test]
fn a_data_directory_path_that_is_a_file_is_refused() {
    let fixture = Fixture::new("not-a-directory");
    let file = fixture.root().join("plain-file");
    fs::write(&file, b"").expect("a file");
    let opened = fixture.runtime.block_on(Store::open(
        file.clone(),
        fixture.keys(&[1]),
        common::registry(),
        common::clock(),
    ));
    assert!(matches!(error_of(opened), StoreError::NotADirectory { path } if path == file));
}

#[test]
fn a_damaged_server_keys_stops_the_open_and_leaves_the_tree_unchanged() {
    let fixture = Fixture::new("damaged-keys");
    fixture.close(fixture.open().expect("set up"));
    let path = fixture.path("server.keys");
    let mut bytes = fs::read(&path).expect("server.keys");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&path, &bytes).expect("damaged");
    let before = snapshot(&fixture.data());
    let error = error_of(fixture.open());
    assert!(
        matches!(
            &error,
            StoreError::ServerKeys {
                source: ServerKeysError::Authentication { .. },
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(snapshot(&fixture.data()), before, "a file changed");
}

#[test]
fn a_link_in_place_of_a_tree_file_is_refused() {
    for name in [".lock", "global.db", "queue.db", "server.keys"] {
        let fixture = Fixture::new(&format!("link-{}", name.trim_start_matches('.')));
        fixture.close(fixture.open().expect("set up"));
        let path = fixture.path(name);
        let target = fixture.root().join("moved");
        fs::rename(&path, &target).expect("moved away");
        symlink(&target, &path).expect("link planted");
        let before = snapshot(&fixture.data());
        let error = error_of(fixture.open());
        assert!(
            matches!(&error, StoreError::NotARegularFile { path: refused } if *refused == path),
            "{name}: {error}"
        );
        assert_eq!(snapshot(&fixture.data()), before, "{name}: a file changed");
    }
}

#[test]
fn a_tree_directory_open_to_others_is_refused() {
    let fixture = Fixture::new("loose-directory");
    fixture.close(fixture.open().expect("set up"));
    for directory in TREE_DIRECTORIES {
        let path = fixture.path(directory);
        set_mode(&path, 0o755);
        let error = error_of(fixture.open());
        assert!(
            matches!(&error, StoreError::Permissions { path: refused, mode: 0o755 } if *refused == path),
            "{directory}: {error}"
        );
        set_mode(&path, 0o700);
    }
    for file in ["global.db", "queue.db", ".lock"] {
        let path = fixture.path(file);
        set_mode(&path, 0o640);
        let error = error_of(fixture.open());
        assert!(
            matches!(&error, StoreError::Permissions { path: refused, mode: 0o640 } if *refused == path),
            "{file}: {error}"
        );
        set_mode(&path, 0o600);
    }
    fixture.close(fixture.open().expect("opened with the modes restored"));
}
