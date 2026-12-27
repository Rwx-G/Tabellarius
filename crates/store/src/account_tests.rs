//! Account databases (matrix row Account store): lazy open under the
//! account's DEK, the same connection and cache sizes as the server
//! databases, idle close on a manual clock, and account and Shadow DEK
//! rotation through keyring ops.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_crypto::{KeyGeneration, KeyKind, MasterKeys};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION, STORE_READ_POOL_CONNECTIONS,
};
use tabellarius_vfs::{EncryptedDatabase, OpenOptions};

use crate::database::lock as lock_mutex;
use crate::keyring::{
    self, AddAccountDek, KEYRING_TABLE, KeyCopy, KeyringError, KeyringFamily, KeyringOp, RewrapKeys,
};
use crate::registry::OPLOG_TABLE;
use crate::test_families::{Beta, BetaOp, Note};
use crate::test_support::{Scratch, master_keys, runtime, snapshot, test_registry};
use crate::writer::OpFailure;
use crate::{ACCOUNT_IDLE_CLOSE, Batch, DatabaseName, Store, StoreError};

pub(crate) const AT_UNIX_MS: i64 = 1_796_515_200_000;

/// A data directory, its KEKs and a manual clock.
pub(crate) struct Fixture {
    scratch: Scratch,
    pub(crate) clock: Arc<ManualClock>,
    pub(crate) runtime: tokio::runtime::Runtime,
}

impl Fixture {
    pub(crate) fn new(name: &str) -> Self {
        let scratch = Scratch::new(&format!("keys-{name}"));
        std::fs::create_dir(scratch.path().join("data")).expect("data directory");
        Self {
            scratch,
            clock: Arc::new(ManualClock::new(AT_UNIX_MS)),
            runtime: runtime(),
        }
    }

    pub(crate) fn data(&self) -> PathBuf {
        self.scratch.path().join("data")
    }

    pub(crate) fn keys(&self, generations: &[u32]) -> MasterKeys {
        master_keys(self.scratch.path(), generations)
    }

    pub(crate) fn open_with_keys(&self, generations: &[u32]) -> Result<Store, StoreError> {
        self.runtime.block_on(Store::open(
            self.data(),
            Arc::new(self.keys(generations)),
            test_registry(),
            Arc::clone(&self.clock) as Arc<dyn tabellarius_types::Clock>,
        ))
    }

    pub(crate) fn open(&self) -> Store {
        self.open_with_keys(&[1]).expect("opened")
    }

    pub(crate) fn close(&self, store: Store) {
        self.runtime.block_on(store.close()).expect("closed");
    }

    pub(crate) fn count(&self, store: &Store, name: DatabaseName, sql: &str) -> i64 {
        let sql = sql.to_owned();
        self.runtime
            .block_on(store.read(name, move |connection| {
                connection.query_row(&sql, [], |row| row.get(0))
            }))
            .expect("counted")
    }

    /// Creates `account`'s keys through a keyring op in `global.db`.
    pub(crate) fn create_account(&self, store: &Store, account: AccountId) {
        let mut batch = batch();
        batch.push::<KeyringFamily>(store.new_account_keys(account).expect("keys"));
        self.runtime
            .block_on(store.submit(DatabaseName::Global, batch))
            .expect("account keys recorded");
    }

    pub(crate) fn keep_note(&self, store: &Store, account: AccountId, text: &str) {
        let mut batch = batch();
        batch.push::<Beta>(BetaOp::KeepNote(Note {
            text: text.to_owned(),
        }));
        self.runtime
            .block_on(store.submit(DatabaseName::Account(account), batch))
            .expect("kept");
    }
}

pub(crate) fn actor() -> Actor {
    Actor::new(Principal::System)
        .with_reason("key test")
        .expect("a short reason")
}

pub(crate) fn batch() -> Batch {
    Batch::new(actor(), Origin::System, AT_UNIX_MS)
}

pub(crate) fn account(value: u64) -> AccountId {
    AccountId::from_allocated(std::num::NonZeroU64::new(value).expect("non-zero"))
}

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("a generation")
}

#[test]
fn an_account_database_opens_on_first_use_under_its_own_dek_and_closes_when_idle() {
    let fixture = Fixture::new("account-lazy");
    let store = fixture.open();
    let id = account(7);
    let name = DatabaseName::Account(id);
    let mut early = batch();
    early.push::<Beta>(BetaOp::KeepNote(Note {
        text: "too early".to_owned(),
    }));
    assert!(matches!(
        fixture.runtime.block_on(store.submit(name, early)),
        Err(StoreError::UnknownAccount { account }) if account == id
    ));
    fixture.create_account(&store, id);
    assert_eq!(store.open_accounts().expect("open"), []);
    assert!(matches!(
        store.versions(name),
        Err(StoreError::AccountNotOpen { account }) if account == id
    ));

    fixture.keep_note(&store, id, "first");
    assert_eq!(store.open_accounts().expect("open"), [id]);
    let path = fixture.data().join(name.relative_path());
    assert!(path.is_file(), "{}", path.display());
    let directory = path.parent().expect("account directory");
    let mode = std::fs::metadata(directory)
        .expect("directory")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert_eq!(
        fixture.count(&store, name, "SELECT count(*) FROM beta_account_notes"),
        1
    );
    // Its own oplog, its own seq.
    assert_eq!(fixture.count(&store, name, "SELECT max(seq) FROM oplog"), 1);
    assert_eq!(
        store
            .page_key_state(name)
            .expect("open")
            .seals_made
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [generation(1)]
    );

    store.wait_released(id);
    fixture
        .clock
        .elapse(ACCOUNT_IDLE_CLOSE - Duration::from_secs(1));
    // A wall clock set back is not time passing.
    fixture.clock.advance(-86_400_000);
    assert_eq!(
        fixture
            .runtime
            .block_on(store.close_idle_accounts())
            .expect("swept")
            .closed,
        []
    );
    fixture.clock.elapse(Duration::from_secs(1));
    assert_eq!(
        fixture
            .runtime
            .block_on(store.close_idle_accounts())
            .expect("swept")
            .closed,
        [id]
    );
    assert_eq!(store.open_accounts().expect("open"), []);

    // Closed, the file does not open under the server DEK: its pages are
    // under the account's own key.
    {
        let state = store.state().expect("open");
        let server_deks = lock_mutex(&state.server_deks);
        let foreign =
            EncryptedDatabase::open(&path, &name.scope(), &server_deks, &OpenOptions::new())
                .and_then(|database| database.inspect())
                .map_err(|error| error.to_string())
                .and_then(|connection| {
                    connection
                        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
                            row.get::<_, i64>(0)
                        })
                        .map_err(|error| error.to_string())
                });
        assert!(foreign.is_err(), "{foreign:?}");
    }

    // The next use opens it again, with what it held.
    assert_eq!(
        fixture.count(&store, name, "SELECT count(*) FROM beta_account_notes"),
        1
    );
    assert_eq!(store.open_accounts().expect("open"), [id]);
    fixture.close(store);
}

#[test]
fn a_probe_reaches_an_open_account_and_does_not_keep_it_open() {
    let fixture = Fixture::new("account-probed");
    let store = fixture.open();
    let id = account(3);
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "opened");
    fixture.clock.elapse(ACCOUNT_IDLE_CLOSE);
    let probes = store.probe_writers().expect("open");
    let probed: Vec<DatabaseName> = probes.iter().map(|probe| probe.database).collect();
    assert_eq!(probed.last(), Some(&DatabaseName::Account(id)));
    assert_eq!(probed, store.open_databases().expect("open"));
    for probe in probes {
        fixture
            .runtime
            .block_on(probe.answered())
            .expect("a working writer");
    }
    store.wait_released(id);
    let swept = fixture.runtime.block_on(store.close_idle_accounts());
    assert_eq!(
        swept.expect("swept").closed,
        [id],
        "a probe counted as a use"
    );
    fixture.close(store);
}

#[test]
fn an_account_database_in_use_is_not_closed() {
    let fixture = Fixture::new("account-in-use");
    let store = fixture.open();
    let id = account(3);
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "held");
    let held = store
        .state()
        .expect("open")
        .open_database(DatabaseName::Account(id))
        .expect("open");
    fixture.clock.elapse(ACCOUNT_IDLE_CLOSE * 2);
    assert_eq!(
        fixture
            .runtime
            .block_on(store.close_idle_accounts())
            .expect("swept")
            .closed,
        []
    );
    drop(held);
    // Idle time counts from the end of the last use.
    fixture.keep_note(&store, id, "used again");
    store.wait_released(id);
    assert_eq!(
        fixture
            .runtime
            .block_on(store.close_idle_accounts())
            .expect("swept")
            .closed,
        []
    );
    fixture.clock.elapse(ACCOUNT_IDLE_CLOSE);
    assert_eq!(
        fixture
            .runtime
            .block_on(store.close_idle_accounts())
            .expect("swept")
            .closed,
        [id]
    );
    fixture.close(store);
}

/// Whoever opened one for a look closes it at once, but not under somebody's hands.
#[test]
fn an_account_database_is_closed_when_asked_unless_it_is_held() {
    let fixture = Fixture::new("account-close-now");
    let store = fixture.open();
    let (id, other) = (account(3), account(4));
    for id in [id, other] {
        fixture.create_account(&store, id);
        fixture.keep_note(&store, id, "kept");
        store.wait_released(id);
    }
    let close = |id| {
        let closed = fixture.runtime.block_on(store.close_account(id));
        closed.expect("closed cleanly");
    };
    let state = store.state().expect("open");
    let held = state.open_database(DatabaseName::Account(id));
    close(id);
    assert_eq!(store.open_accounts().expect("open"), [id, other]);
    drop(held);
    close(id);
    assert_eq!(store.open_accounts().expect("open"), [other]);
    close(id);
    let count = "SELECT count(*) FROM beta_account_notes";
    assert_eq!(fixture.count(&store, DatabaseName::Account(id), count), 1);
    fixture.close(store);
}

#[test]
fn an_account_database_is_sized_like_the_server_databases() {
    let fixture = Fixture::new("account-limits");
    let store = fixture.open();
    let id = account(5);
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "sized");
    let expected_cache =
        -i64::try_from(SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION / 1024).expect("KiB");
    let state = store.state().expect("open");
    for name in [DatabaseName::Global, DatabaseName::Account(id)] {
        let database = state.open_database(name).expect("open");
        assert_eq!(
            database.read_permits.available_permits(),
            STORE_READ_POOL_CONNECTIONS,
            "{name}"
        );
        let readers = lock_mutex(&database.readers);
        assert_eq!(readers.len(), STORE_READ_POOL_CONNECTIONS, "{name}");
        for connection in readers.iter().chain([&*lock_mutex(&database.writer)]) {
            let cache: i64 = connection
                .pragma_query_value(None, "cache_size", |row| row.get(0))
                .expect("cache_size");
            assert_eq!(cache, expected_cache, "{name}");
        }
    }
    fixture.close(store);
}

#[test]
fn an_account_dek_rotation_is_a_keyring_op_and_old_pages_stay_readable() {
    let fixture = Fixture::new("account-rotation");
    let store = fixture.open();
    let id = account(11);
    let name = DatabaseName::Account(id);
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "under generation 1");
    let server_keys = std::fs::read(fixture.data().join("server.keys")).expect("server.keys");

    let rotated = fixture
        .runtime
        .block_on(store.rotate_account_dek(id, actor(), Origin::Administrator, AT_UNIX_MS))
        .expect("rotated");
    assert_eq!(rotated, generation(2));
    let live: Vec<KeyGeneration> = store
        .page_key_state(name)
        .expect("open")
        .seals_made
        .keys()
        .copied()
        .collect();
    assert_eq!(
        live,
        [generation(1), generation(2)],
        "both generations live"
    );
    fixture.keep_note(&store, id, "under generation 2");
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Global,
            &format!(
                "SELECT count(*) FROM {KEYRING_TABLE} WHERE owner = 'account/{id}' AND kind = {}",
                KeyKind::AccountDek.code()
            )
        ),
        2
    );
    let keyring_ops = fixture.count(
        &store,
        DatabaseName::Global,
        &format!(
            "SELECT count(*) FROM {OPLOG_TABLE} WHERE family = {}",
            FamilyId::KEYRING.code()
        ),
    );
    assert_eq!(keyring_ops, 2, "CreateAccountKeys, then AddAccountDek");
    assert_eq!(
        std::fs::read(fixture.data().join("server.keys")).expect("server.keys"),
        server_keys,
        "an account rotation does not touch server.keys"
    );
    fixture.close(store);

    let store = fixture.open();
    assert_eq!(
        fixture.count(&store, name, "SELECT count(*) FROM beta_account_notes"),
        2
    );
    fixture.close(store);
}

#[test]
fn a_rotation_of_a_closed_account_is_learned_at_its_next_open() {
    let fixture = Fixture::new("account-rotation-closed");
    let store = fixture.open();
    let id = account(12);
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "before");
    store.wait_released(id);
    fixture.clock.elapse(ACCOUNT_IDLE_CLOSE);
    let swept = fixture.runtime.block_on(store.close_idle_accounts());
    assert_eq!(swept.expect("swept").closed, [id]);
    let before = snapshot(&fixture.data().join("accounts"));
    fixture
        .runtime
        .block_on(store.rotate_account_dek(id, actor(), Origin::Administrator, AT_UNIX_MS))
        .expect("rotated");
    assert_eq!(
        snapshot(&fixture.data().join("accounts")),
        before,
        "a closed account is not opened"
    );
    fixture.keep_note(&store, id, "after");
    let live: Vec<KeyGeneration> = store
        .page_key_state(DatabaseName::Account(id))
        .expect("open")
        .seals_made
        .keys()
        .copied()
        .collect();
    assert_eq!(live, [generation(1), generation(2)]);
    fixture.close(store);
}

#[test]
fn shadow_dek_generations_are_keyring_ops() {
    let fixture = Fixture::new("shadow");
    let store = fixture.open();
    for expected in [1, 2] {
        let added = fixture
            .runtime
            .block_on(store.add_shadow_dek(actor(), Origin::System, AT_UNIX_MS))
            .expect("added");
        assert_eq!(added, generation(expected));
    }
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Global,
            &format!(
                "SELECT count(*) FROM {KEYRING_TABLE} WHERE owner = 'shadow' AND kind = {}",
                KeyKind::ShadowDek.code()
            )
        ),
        2
    );
    fixture.close(store);
}

#[test]
fn an_account_keyring_op_out_of_order_fails() {
    let fixture = Fixture::new("keyring-order");
    let store = fixture.open();
    let id = account(9);
    fixture.create_account(&store, id);
    let mut again = batch();
    again.push::<KeyringFamily>(store.new_account_keys(id).expect("keys"));
    assert!(matches!(
        fixture.runtime.block_on(store.submit(DatabaseName::Global, again)),
        Err(StoreError::OpFailed { family, .. }) if family == FamilyId::KEYRING
    ));
    fixture.close(store);
}

/// The keyring error an op failed with.
fn keyring_failure(result: Result<crate::Committed, StoreError>) -> KeyringError {
    match result {
        Err(StoreError::OpFailed {
            source: OpFailure::Apply(error),
            ..
        }) => *error.downcast::<KeyringError>().expect("a keyring error"),
        Err(other) => panic!("expected a failed keyring op, got {other}"),
        Ok(_) => panic!("expected a failed keyring op, it committed"),
    }
}

fn keyring_rows(fixture: &Fixture, store: &Store) -> Vec<(String, i64, i64, i64, Vec<u8>)> {
    fixture
        .runtime
        .block_on(store.read(DatabaseName::Global, |connection| {
            connection
                .prepare(&format!(
                    "SELECT owner, kind, generation, kek_generation, wrapped FROM {KEYRING_TABLE}
                     ORDER BY owner, kind, generation, kek_generation"
                ))?
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?
                .collect()
        }))
        .expect("read")
}

fn submit_keyring_op(fixture: &Fixture, store: &Store, op: KeyringOp) -> KeyringError {
    let mut batch = batch();
    batch.push::<KeyringFamily>(op);
    keyring_failure(
        fixture
            .runtime
            .block_on(store.submit(DatabaseName::Global, batch)),
    )
}

#[test]
fn keyring_ops_out_of_sequence_or_naming_unknown_keys_fail_and_change_nothing() {
    let fixture = Fixture::new("keyring-sequence");
    let store = fixture.open();
    let id = account(13);
    fixture.create_account(&store, id);
    let before = keyring_rows(&fixture, &store);
    let master_keys = fixture.keys(&[1]);
    let dek = |generation| {
        keyring::create_key(&master_keys, Some(id), KeyKind::AccountDek, generation)
            .expect("a key")
            .to_bytes()
            .to_vec()
    };
    for (stale_or_skipped, recorded) in [(1, 2), (3, 2)] {
        let failure = submit_keyring_op(
            &fixture,
            &store,
            KeyringOp::AddAccountDek(AddAccountDek {
                account: id,
                dek: dek(stale_or_skipped),
            }),
        );
        assert!(
            matches!(failure, KeyringError::UnexpectedKey { generation, found_generation, .. }
                if generation == recorded && found_generation == stale_or_skipped),
            "{failure}"
        );
    }
    let failure = submit_keyring_op(
        &fixture,
        &store,
        KeyringOp::RewrapKeys(RewrapKeys {
            copies: vec![KeyCopy {
                owner: Some(id),
                wrapped: dek(5),
            }],
        }),
    );
    assert!(
        matches!(
            failure,
            KeyringError::UnknownKey {
                kind: KeyKind::AccountDek,
                generation: 5,
                ..
            }
        ),
        "{failure}"
    );
    // Another key under a recorded generation and KEK generation.
    let failure = submit_keyring_op(
        &fixture,
        &store,
        KeyringOp::RewrapKeys(RewrapKeys {
            copies: vec![KeyCopy {
                owner: Some(id),
                wrapped: dek(1),
            }],
        }),
    );
    assert!(
        matches!(
            failure,
            KeyringError::ConflictingCopy {
                generation: 1,
                kek_generation: 1,
                ..
            }
        ),
        "{failure}"
    );
    assert_eq!(keyring_rows(&fixture, &store), before);
    fixture.close(store);
}

#[test]
fn an_account_key_without_a_loaded_copy_is_an_error_naming_it() {
    let fixture = Fixture::new("key-not-loaded");
    fixture.close(fixture.open_with_keys(&[1]).expect("opened"));
    // Created under KEK generation 2, while `server.keys` stays under 1.
    let store = fixture.open_with_keys(&[1, 2]).expect("opened");
    let id = account(17);
    fixture.create_account(&store, id);
    fixture.close(store);

    let store = fixture
        .open_with_keys(&[1])
        .expect("opened under KEK 1 only");
    let refused = fixture.runtime.block_on(store.blob_id_key(id));
    assert!(
        matches!(&refused, Err(StoreError::KeyNotLoaded { kind: KeyKind::AccountDek, generation: 1, owner })
            if *owner == format!("account/{id}")),
        "{:?}",
        refused.err()
    );
    let refused =
        fixture
            .runtime
            .block_on(store.rewrap_keys(actor(), Origin::Administrator, AT_UNIX_MS));
    assert!(
        matches!(&refused, Err(StoreError::KeyNotLoaded { .. })),
        "{:?}",
        refused.err()
    );
    fixture.close(store);
}

#[test]
fn a_rewrap_refuses_copies_holding_different_keys() {
    let fixture = Fixture::new("copies-differ");
    let store = fixture.open_with_keys(&[1]).expect("opened");
    let id = account(19);
    fixture.create_account(&store, id);
    fixture.close(store);
    // A copy under KEK generation 2 of another key with the same name.
    let store = fixture.open_with_keys(&[1, 2]).expect("opened");
    let impostor = keyring::create_key(&fixture.keys(&[1, 2]), Some(id), KeyKind::AccountDek, 1)
        .expect("a key");
    let mut batch = batch();
    batch.push::<KeyringFamily>(KeyringOp::RewrapKeys(RewrapKeys {
        copies: vec![KeyCopy {
            owner: Some(id),
            wrapped: impostor.to_bytes().to_vec(),
        }],
    }));
    fixture
        .runtime
        .block_on(store.submit(DatabaseName::Global, batch))
        .expect("a new KEK generation's copy is recorded");
    fixture.close(store);

    let store = fixture.open_with_keys(&[1, 2, 3]).expect("opened");
    let refused =
        fixture
            .runtime
            .block_on(store.rewrap_keys(actor(), Origin::Administrator, AT_UNIX_MS));
    assert!(
        matches!(
            &refused,
            Err(StoreError::KeyCopiesDiffer {
                kind: KeyKind::AccountDek,
                generation: 1,
                ..
            })
        ),
        "{:?}",
        refused.err()
    );
    fixture.close(store);
}

#[test]
fn the_blob_id_key_survives_a_close_an_idle_close_and_a_kek_rewrap() {
    let fixture = Fixture::new("blob-id-key");
    let store = fixture.open_with_keys(&[1]).expect("opened");
    let id = account(23);
    fixture.create_account(&store, id);
    let tag = |store: &Store| {
        fixture
            .runtime
            .block_on(store.blob_id_key(id))
            .expect("the blob-id key")
            .sign(b"a blob")
    };
    let first = tag(&store);
    store.wait_released(id);
    fixture.clock.elapse(ACCOUNT_IDLE_CLOSE);
    assert_eq!(
        fixture
            .runtime
            .block_on(store.close_idle_accounts())
            .expect("swept")
            .closed,
        [id]
    );
    assert_eq!(tag(&store), first, "after an idle close");
    fixture.close(store);
    let store = fixture.open_with_keys(&[1]).expect("reopened");
    assert_eq!(tag(&store), first, "after a close");
    fixture.close(store);
    let store = fixture.open_with_keys(&[1, 2]).expect("opened");
    fixture
        .runtime
        .block_on(store.rewrap_keys(actor(), Origin::Administrator, AT_UNIX_MS))
        .expect("re-wrapped");
    fixture.close(store);
    let store = fixture
        .open_with_keys(&[2])
        .expect("opened under KEK 2 only");
    assert_eq!(tag(&store), first, "after a KEK re-wrap");
    fixture.close(store);
}

/// Each waits for the disk several times: one after the other, those of fifty
/// accounts would outlast a drain.
#[test]
fn a_database_that_is_slow_to_close_holds_up_no_other() {
    let fixture = Fixture::new("close-at-once");
    let store = fixture.open();
    let accounts = [1, 2, 3].map(account);
    for account in accounts {
        fixture.create_account(&store, account);
        fixture.keep_note(&store, account, "in the WAL");
        store.wait_released(account);
    }
    let open = |name| store.state().expect("open").open_database(name);
    let logs = accounts.map(|account| {
        let path = open(DatabaseName::Account(account)).expect("open");
        let log = PathBuf::from(format!("{}-wal", path.path().display()));
        assert!(log.exists(), "{log:?}");
        log
    });
    // Closed first when they are closed in turn.
    let slow = open(DatabaseName::Global).expect("open");
    let writing = crate::database::lock(&slow.writer);
    let closing = std::thread::spawn(move || runtime().block_on(store.close()));
    // SQLite removes the log of a database with its last connection.
    let closed = (0..10_000).any(|_| {
        std::thread::sleep(Duration::from_millis(1));
        logs.iter().all(|log| !log.exists())
    });
    assert!(closed, "an account waits for another database");
    assert!(!closing.is_finished());
    drop(writing);
    drop(slow);
    closing.join().expect("joined").expect("closed");
    fixture.close(fixture.open());
}

#[test]
fn close_returns_only_once_no_job_holds_a_database() {
    let fixture = Fixture::new("close-waits");
    let store = fixture.open();
    // A pool job still using `global.db` when the store closes.
    let held = store
        .state()
        .expect("open")
        .open_database(DatabaseName::Global)
        .expect("open");
    let closing = std::thread::spawn(move || runtime().block_on(store.close()));
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !closing.is_finished(),
        "close returned while a job held global.db"
    );
    assert!(
        matches!(fixture.open_with_keys(&[1]), Err(StoreError::Locked { .. })),
        "the lock was released while a job held global.db"
    );
    drop(held);
    closing.join().expect("joined").expect("closed");
    fixture.close(fixture.open());
}
