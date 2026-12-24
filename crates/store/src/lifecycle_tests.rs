//! Tests of the lifecycle registry: what building it refuses, the gaps a
//! store's tables leave in it, the file kinds of a data directory, and a
//! retention prune that replays to the same rows at any later time.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tabellarius_crypto::BLOB_ID_LEN;
use tabellarius_types::Clock;
use tabellarius_types::actor::Origin;
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::limits::DELIVERY_HISTORY_RETENTION;

use crate::account_tests::{AT_UNIX_MS, Fixture, account, actor, batch};
use crate::blobs::TEMPORARY_PREFIX;
use crate::keyring::{KEYRING_TABLE, KeyringFamily};
use crate::lifecycle::{FileKind, GapProblem, LifecycleError, LifecycleRegistryBuilder};
use crate::ops::{
    CodecError, DatabaseKind, JournalTable, OpFamily, StorageEffect, Table, Variant,
    decode_payload, encode_payload,
};
use crate::registry::{OPLOG_TABLE, Registry};
use crate::server_keys::temporary_beside;
use crate::test_families::{
    ALPHA_WIDGETS, Alpha, Beta, Gamma, RecordDelivery, TestFamilyError, ZETA_ATTEMPTS,
    ZETA_DELIVERIES, Zeta, ZetaOp, fresh_store_lifecycle_gaps,
};
use crate::test_support::{BETA_WITHOUT_ACCOUNT_NOTE, Scratch, Shaped, test_registry};
use crate::tree;
use crate::tx::Tx;
use crate::{Batch, DatabaseName, LifecycleRegistry, LogStream, Store, StoreError, TableLifecycle};

fn lifecycle(registry: &Registry) -> LifecycleRegistry {
    LifecycleRegistry::builder(registry)
        .build()
        .expect("the lifecycle registry builds")
}

const NOTHING_KEPT: Lifecycle = Lifecycle::NO_PERSONAL_DATA;

#[test]
fn every_table_of_fresh_stores_of_every_kind_is_registered() {
    let scratch = Scratch::new("lifecycle-fresh");
    let registry = test_registry();
    let gaps =
        fresh_store_lifecycle_gaps(Arc::clone(&registry), &lifecycle(&registry), scratch.path())
            .expect("the check runs");
    assert_eq!(gaps, []);
}

#[test]
fn a_table_nobody_registered_is_named() {
    let scratch = Scratch::new("lifecycle-unregistered");
    let registry = Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Alpha>()
            .family::<Shaped<BETA_WITHOUT_ACCOUNT_NOTE>>()
            .build()
            .expect("registry"),
    );
    let unregistered_family = <Shaped<BETA_WITHOUT_ACCOUNT_NOTE> as OpFamily>::ID;
    assert!(matches!(
        LifecycleRegistry::builder(&registry).build(),
        Err(LifecycleError::Unregistered { family, .. }) if family == unregistered_family
    ));
    let without_it = Registry::builder()
        .family::<KeyringFamily>()
        .family::<Alpha>()
        .build()
        .expect("registry");
    let gaps = fresh_store_lifecycle_gaps(registry, &lifecycle(&without_it), scratch.path())
        .expect("the check runs");
    let found: BTreeSet<(DatabaseKind, String)> = gaps
        .iter()
        .map(|gap| {
            assert_eq!(gap.problem, GapProblem::Unregistered, "{gap}");
            assert!(gap.to_string().contains(&gap.table), "{gap}");
            (gap.database.kind(), gap.table.clone())
        })
        .collect();
    let unregistered: BTreeSet<(DatabaseKind, String)> =
        <Shaped<BETA_WITHOUT_ACCOUNT_NOTE> as OpFamily>::TABLES
            .iter()
            .map(|table| (table.database, table.name.to_owned()))
            .collect();
    assert!(!unregistered.is_empty());
    assert_eq!(found, unregistered);
}

#[test]
fn a_registered_table_a_store_does_not_hold_is_named() {
    let fixture = Fixture::new("lifecycle-absent");
    let lifecycle = LifecycleRegistry::builder(&test_registry())
        .store_table(TableLifecycle {
            table: "store_nowhere",
            database: DatabaseKind::Queue,
            class: LifecycleClass::Bookkeeping,
            lifecycle: NOTHING_KEPT,
            residue: None,
        })
        .build()
        .expect("lifecycle");
    let store = fixture.open();
    let gaps = fixture
        .runtime
        .block_on(store.lifecycle_gaps(&lifecycle))
        .expect("gaps");
    fixture.close(store);
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0].database, DatabaseName::Queue);
    assert_eq!(gaps[0].table, "store_nowhere");
    assert_eq!(gaps[0].problem, GapProblem::Absent);
}

/// Runs `sql` in a write transaction of `global.db`, behind the API.
fn write_global(fixture: &Fixture, store: &Store, sql: &str) {
    let state = Arc::clone(store.state().expect("open"));
    let sql = sql.to_owned();
    fixture
        .runtime
        .block_on(store.pool.run(move |on_pool| {
            let database = state.database(DatabaseName::Global);
            database.write(on_pool, |transaction| {
                transaction
                    .execute_batch(&sql)
                    .map_err(StoreError::sql(database.path()))
            })
        }))
        .expect("written");
}

/// The FTS5 table of [`Searching`].
const SEARCH: &str = "zeta_search";

/// A family owning an FTS5 table. Only the schema of a derived table may
/// create one, so the test creates it behind the API before this family
/// opens.
struct Searching;

impl OpFamily for Searching {
    const ID: FamilyId = FamilyId::TEST_DELTA;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "IndexText",
        version: 1,
        database: DatabaseKind::Global,
        storage: StorageEffect::Grows,
        derived: &[],
    }];
    const TABLES: &'static [Table] = &[Table {
        name: SEARCH,
        database: DatabaseKind::Global,
        schema: "CREATE VIRTUAL TABLE zeta_search USING fts5(text);",
        keyed_hash: None,
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[registration(
        SEARCH,
        DatabaseKind::Global,
        LifecycleClass::OpLogged,
    )];

    type Op = u16;
    type Error = TestFamilyError;

    fn variant(op: &u16) -> u16 {
        *op
    }

    fn encode(op: &u16) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_variant: u16, _version: u16, payload: &[u8]) -> Result<u16, CodecError> {
        decode_payload(payload)
    }

    fn apply(_op: &u16, _tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        Ok(())
    }

    fn golden_samples() -> Vec<u16> {
        vec![1]
    }
}

#[test]
fn the_shadow_tables_of_an_fts5_table_are_covered_by_its_registration() {
    let fixture = Fixture::new("lifecycle-fts5");
    let store = fixture.open();
    write_global(
        &fixture,
        &store,
        &format!("CREATE VIRTUAL TABLE {SEARCH} USING fts5(text)"),
    );
    let unregistered = fixture
        .runtime
        .block_on(store.lifecycle_gaps(&lifecycle(&test_registry())))
        .expect("gaps");
    fixture.close(store);
    let named: BTreeSet<&str> = unregistered.iter().map(|gap| gap.table.as_str()).collect();
    assert!(named.contains(SEARCH), "{unregistered:?}");
    assert!(
        named.len() > 1,
        "the shadow tables are named too while their parent is not registered: {unregistered:?}"
    );
    assert!(
        named.iter().all(|table| table.starts_with(SEARCH)),
        "{unregistered:?}"
    );

    let searching = Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Alpha>()
            .family::<Beta>()
            .family::<Gamma>()
            .family::<Zeta>()
            .family::<Searching>()
            .build()
            .expect("registry"),
    );
    let store = fixture
        .runtime
        .block_on(Store::open(
            fixture.data(),
            Arc::new(fixture.keys(&[1])),
            Arc::clone(&searching),
            Arc::clone(&fixture.clock) as Arc<dyn Clock>,
        ))
        .expect("opened with the family owning the FTS5 table");
    let covered = fixture
        .runtime
        .block_on(store.lifecycle_gaps(&lifecycle(&searching)))
        .expect("gaps");
    fixture.close(store);
    assert_eq!(covered, []);
}

/// Every class but the key file's.
const OTHER_CLASSES: [LifecycleClass; 5] = [
    LifecycleClass::OpLogged,
    LifecycleClass::Derived,
    LifecycleClass::Journal,
    LifecycleClass::Bookkeeping,
    LifecycleClass::Ephemeral,
];

/// Every key-file entry of `lifecycle`, tables, file kinds and log streams.
fn key_file_entries(lifecycle: &LifecycleRegistry) -> Vec<String> {
    let tables = lifecycle
        .tables()
        .filter(|table| table.registration.class == LifecycleClass::KeyFile)
        .map(|table| table.registration.table.to_owned());
    let files = lifecycle
        .file_kinds()
        .iter()
        .filter(|kind| kind.class == Some(LifecycleClass::KeyFile))
        .map(|kind| kind.path.to_owned());
    let streams = lifecycle
        .log_streams()
        .iter()
        .filter(|stream| stream.class == LifecycleClass::KeyFile)
        .map(|stream| stream.name.to_owned());
    tables.chain(files).chain(streams).collect()
}

#[test]
fn server_keys_is_the_only_key_file() {
    let registry = test_registry();
    assert_eq!(key_file_entries(&lifecycle(&registry)), [tree::SERVER_KEYS]);

    let key_file = |path| FileKind {
        path,
        class: Some(LifecycleClass::KeyFile),
        lifecycle: NOTHING_KEPT,
        note: "",
    };
    assert!(matches!(
        LifecycleRegistry::builder(&registry)
            .file_kind(key_file("other.keys"))
            .build(),
        Err(LifecycleError::SecondKeyFile { entry }) if entry.contains("other.keys")
    ));
    assert!(matches!(
        LifecycleRegistry::builder(&registry)
            .log_stream(LogStream {
                name: "keys",
                class: LifecycleClass::KeyFile,
                lifecycle: NOTHING_KEPT,
            })
            .build(),
        Err(LifecycleError::SecondKeyFile { entry }) if entry.contains("keys")
    ));
    assert!(matches!(
        LifecycleRegistry::builder(&registry)
            .store_table(TableLifecycle {
                table: "store_keys",
                database: DatabaseKind::Global,
                class: LifecycleClass::KeyFile,
                lifecycle: NOTHING_KEPT,
                residue: None,
            })
            .build(),
        Err(LifecycleError::SecondKeyFile { entry }) if entry.contains("store_keys")
    ));

    for declared in OTHER_CLASSES.map(Some).into_iter().chain([None]) {
        let refused = LifecycleRegistryBuilder::families(&registry)
            .file_kind(FileKind {
                path: tree::SERVER_KEYS,
                class: declared,
                lifecycle: NOTHING_KEPT,
                note: "",
            })
            .build();
        assert!(
            matches!(refused, Err(LifecycleError::ServerKeysClass { declared: found }) if found == declared),
            "{declared:?}: {refused:?}"
        );
    }
    assert_eq!(
        LifecycleRegistryBuilder::families(&registry)
            .build()
            .map(drop),
        Err(LifecycleError::ServerKeysMissing)
    );
}

#[test]
fn a_file_kind_has_no_class_and_none_registers_twice() {
    let registry = test_registry();
    let registered = lifecycle(&registry);
    let first = registered.file_kinds()[0];
    assert_eq!(
        LifecycleRegistry::builder(&registry)
            .file_kind(first)
            .build()
            .map(drop),
        Err(LifecycleError::DuplicateFileKind { path: first.path })
    );
    assert_eq!(
        LifecycleRegistry::builder(&registry)
            .file_kind(FileKind {
                path: "spare.db",
                class: Some(LifecycleClass::Ephemeral),
                lifecycle: NOTHING_KEPT,
                note: "",
            })
            .build()
            .map(drop),
        Err(LifecycleError::FileKindClass {
            path: "spare.db",
            class: LifecycleClass::Ephemeral
        })
    );
    let stream = LogStream {
        name: "mail",
        class: LifecycleClass::Ephemeral,
        lifecycle: NOTHING_KEPT,
    };
    assert_eq!(
        LifecycleRegistry::builder(&registry)
            .log_stream(stream)
            .log_stream(stream)
            .build()
            .map(drop),
        Err(LifecycleError::DuplicateLogStream { name: "mail" })
    );
}

#[test]
fn store_tables_are_bookkeeping_and_log_streams_journal_or_ephemeral() {
    let registry = test_registry();
    for class in OTHER_CLASSES {
        let as_store_table = LifecycleRegistry::builder(&registry)
            .store_table(registration("store_spare", DatabaseKind::Global, class))
            .build()
            .map(drop);
        if class == LifecycleClass::Bookkeeping {
            assert_eq!(as_store_table, Ok(()));
        } else {
            assert_eq!(
                as_store_table,
                Err(LifecycleError::StoreTableClass {
                    table: "store_spare",
                    class
                })
            );
        }
        let as_stream = LifecycleRegistry::builder(&registry)
            .log_stream(LogStream {
                name: "spare",
                class,
                lifecycle: NOTHING_KEPT,
            })
            .build()
            .map(drop);
        if matches!(class, LifecycleClass::Journal | LifecycleClass::Ephemeral) {
            assert_eq!(as_stream, Ok(()));
        } else {
            assert_eq!(
                as_stream,
                Err(LifecycleError::LogStreamClass {
                    name: "spare",
                    class
                })
            );
        }
    }
}

#[test]
fn a_lifecycle_that_does_not_hold_together_is_refused_on_every_entry() {
    let registry = test_registry();
    let unretained = Lifecycle {
        personal_data: PersonalData::Mixed,
        retention: Retention::NotApplicable,
        deletion: &[DeletionHook::RetentionPrune],
    };
    let problem = unretained.problem().expect("a problem");
    let refused = |built: Result<LifecycleRegistry, LifecycleError>, entry: &str| {
        assert!(
            matches!(&built, Err(LifecycleError::Inconsistent { entry: found, problem: why })
                if found.contains(entry) && *why == problem),
            "{entry}: {:?}",
            built.map(drop)
        );
    };
    refused(
        LifecycleRegistry::builder(&registry)
            .store_table(TableLifecycle {
                lifecycle: unretained,
                ..registration(
                    "store_spare",
                    DatabaseKind::Global,
                    LifecycleClass::Bookkeeping,
                )
            })
            .build(),
        "store_spare",
    );
    refused(
        LifecycleRegistry::builder(&registry)
            .file_kind(FileKind {
                path: "spare.db",
                class: None,
                lifecycle: unretained,
                note: "",
            })
            .build(),
        "spare.db",
    );
    refused(
        LifecycleRegistry::builder(&registry)
            .log_stream(LogStream {
                name: "spare",
                class: LifecycleClass::Ephemeral,
                lifecycle: unretained,
            })
            .build(),
        "spare",
    );
    let registered = lifecycle(&registry);
    let every_lifecycle = registered
        .tables()
        .map(|table| table.registration.lifecycle)
        .chain(registered.file_kinds().iter().map(|kind| kind.lifecycle));
    for lifecycle in every_lifecycle {
        assert_eq!(lifecycle.problem(), None, "{lifecycle:?}");
    }
}

#[test]
fn the_store_registers_its_own_tables_and_the_keyring() {
    let registered = lifecycle(&test_registry());
    for database in DatabaseKind::ALL {
        let oplog = registered.table(database, OPLOG_TABLE).expect("oplog");
        assert_eq!(oplog.registration.class, LifecycleClass::Bookkeeping);
    }
    let keyring = registered
        .table(DatabaseKind::Global, KEYRING_TABLE)
        .expect("keyring");
    assert_eq!(keyring.registration.class, LifecycleClass::OpLogged);
    assert_eq!(
        keyring.registration.lifecycle.personal_data,
        PersonalData::Credentials
    );
}

#[test]
fn a_residue_statement_names_its_bounds() {
    let registry = test_registry();
    let registered = lifecycle(&registry);
    let deliveries = registered
        .table(DatabaseKind::Global, ZETA_DELIVERIES)
        .expect("the test family registers its deliveries")
        .registration;
    let stated = deliveries.residue.expect("a residue");
    assert_eq!(stated.missing_bound(), None);
    let with = |residue| {
        LifecycleRegistry::builder(&registry)
            .family_table(
                FamilyId::TEST_ZETA,
                TableLifecycle {
                    residue,
                    ..deliveries
                },
            )
            .build()
            .map(drop)
    };
    for (index, missing) in ResidueBound::REQUIRED.iter().enumerate() {
        let mut bounds = ResidueBound::REQUIRED.to_vec();
        bounds.remove(index);
        let bounded_by: &'static [ResidueBound] = Box::leak(bounds.into_boxed_slice());
        assert_eq!(
            with(Some(OpLogResidue {
                what: "an op",
                bounded_by
            })),
            Err(LifecycleError::ResidueUnbounded {
                table: ZETA_DELIVERIES,
                missing: *missing
            })
        );
    }
    assert_eq!(
        with(Some(OpLogResidue {
            what: " ",
            bounded_by: &ResidueBound::REQUIRED
        })),
        Err(LifecycleError::ResidueUnstated {
            table: ZETA_DELIVERIES
        })
    );
    assert_eq!(
        with(None),
        Err(LifecycleError::ResidueMissing {
            table: ZETA_DELIVERIES,
            personal_data: deliveries.lifecycle.personal_data
        })
    );
    assert_eq!(
        LifecycleRegistry::builder(&registry)
            .store_table(TableLifecycle {
                residue: Some(stated),
                ..registration(
                    "store_residue",
                    DatabaseKind::Global,
                    LifecycleClass::Bookkeeping
                )
            })
            .build()
            .map(drop),
        Err(LifecycleError::ResidueWithoutOps {
            table: "store_residue",
            class: LifecycleClass::Bookkeeping
        })
    );
}

const SQUATTER_ROWS: &str = "squatter_rows";
const SQUATTER_JOURNAL: &str = "squatter_journal";

const fn registration(
    table: &'static str,
    database: DatabaseKind,
    class: LifecycleClass,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database,
        class,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        residue: None,
    }
}

const REGISTERS_A_TABLE_OF_ANOTHER_FAMILY: usize = 0;
const REGISTERS_ITS_TABLE_IN_ANOTHER_DATABASE: usize = 1;
const REGISTERS_ITS_TABLE_UNDER_ANOTHER_CLASS: usize = 2;
const REGISTERS_ITS_JOURNAL_AS_OP_LOGGED: usize = 3;
const REGISTERS_ITS_TABLE_TWICE: usize = 4;
const REGISTERS_THE_OPLOG: usize = 5;
const REGISTERS_EVERYTHING_IT_OWNS: usize = 6;
const FORGETS_ITS_JOURNAL: usize = 7;

const OWNS_ROWS: TableLifecycle = registration(
    SQUATTER_ROWS,
    DatabaseKind::Global,
    LifecycleClass::OpLogged,
);
const OWNS_JOURNAL: TableLifecycle = registration(
    SQUATTER_JOURNAL,
    DatabaseKind::Global,
    LifecycleClass::Journal,
);

const REGISTRATIONS: [&[TableLifecycle]; 8] = [
    &[registration(
        ALPHA_WIDGETS,
        DatabaseKind::Global,
        LifecycleClass::OpLogged,
    )],
    &[registration(
        SQUATTER_ROWS,
        DatabaseKind::Queue,
        LifecycleClass::OpLogged,
    )],
    &[registration(
        SQUATTER_ROWS,
        DatabaseKind::Global,
        LifecycleClass::Derived,
    )],
    &[registration(
        SQUATTER_JOURNAL,
        DatabaseKind::Global,
        LifecycleClass::OpLogged,
    )],
    &[OWNS_ROWS, OWNS_ROWS],
    &[registration(
        OPLOG_TABLE,
        DatabaseKind::Global,
        LifecycleClass::OpLogged,
    )],
    &[OWNS_ROWS, OWNS_JOURNAL],
    &[OWNS_ROWS],
];

/// A family owning one op-logged and one journal table, registering
/// `REGISTRATIONS[CASE]`.
struct Registering<const CASE: usize>;

impl<const CASE: usize> OpFamily for Registering<CASE> {
    const ID: FamilyId = FamilyId::TEST_DELTA;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "SquatTables",
        version: 1,
        database: DatabaseKind::Global,
        storage: StorageEffect::Grows,
        derived: &[],
    }];
    const TABLES: &'static [Table] = &[Table {
        name: SQUATTER_ROWS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE squatter_rows (text TEXT NOT NULL) STRICT;",
        keyed_hash: None,
    }];
    const JOURNAL: &'static [JournalTable] = &[JournalTable {
        name: SQUATTER_JOURNAL,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE squatter_journal (text TEXT NOT NULL) STRICT;",
    }];
    const LIFECYCLE: &'static [TableLifecycle] = REGISTRATIONS[CASE];

    type Op = u16;
    type Error = TestFamilyError;

    fn variant(op: &u16) -> u16 {
        *op
    }

    fn encode(op: &u16) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_variant: u16, _version: u16, payload: &[u8]) -> Result<u16, CodecError> {
        decode_payload(payload)
    }

    fn apply(_op: &u16, _tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        Ok(())
    }

    fn golden_samples() -> Vec<u16> {
        vec![1]
    }
}

fn build_with<F: OpFamily>() -> Result<LifecycleRegistry, LifecycleError> {
    let registry = Registry::builder()
        .family::<Alpha>()
        .family::<F>()
        .build()
        .expect("registry");
    LifecycleRegistry::builder(&registry).build()
}

#[test]
fn a_family_registers_only_the_tables_it_owns_as_it_owns_them() {
    let delta = FamilyId::TEST_DELTA;
    assert_eq!(
        build_with::<Registering<REGISTERS_A_TABLE_OF_ANOTHER_FAMILY>>().map(drop),
        Err(LifecycleError::NotOwned {
            family: delta,
            table: ALPHA_WIDGETS,
            database: DatabaseKind::Global
        })
    );
    assert_eq!(
        build_with::<Registering<REGISTERS_ITS_TABLE_IN_ANOTHER_DATABASE>>().map(drop),
        Err(LifecycleError::NotOwned {
            family: delta,
            table: SQUATTER_ROWS,
            database: DatabaseKind::Queue
        })
    );
    assert_eq!(
        build_with::<Registering<REGISTERS_ITS_TABLE_UNDER_ANOTHER_CLASS>>().map(drop),
        Err(LifecycleError::ClassMismatch {
            family: delta,
            table: SQUATTER_ROWS,
            database: DatabaseKind::Global,
            declared: LifecycleClass::Derived,
            owned_as: LifecycleClass::OpLogged
        })
    );
    assert_eq!(
        build_with::<Registering<REGISTERS_ITS_JOURNAL_AS_OP_LOGGED>>().map(drop),
        Err(LifecycleError::ClassMismatch {
            family: delta,
            table: SQUATTER_JOURNAL,
            database: DatabaseKind::Global,
            declared: LifecycleClass::OpLogged,
            owned_as: LifecycleClass::Journal
        })
    );
    assert_eq!(
        build_with::<Registering<REGISTERS_ITS_TABLE_TWICE>>().map(drop),
        Err(LifecycleError::DuplicateTable {
            table: SQUATTER_ROWS,
            database: DatabaseKind::Global
        })
    );
    assert_eq!(
        build_with::<Registering<REGISTERS_THE_OPLOG>>().map(drop),
        Err(LifecycleError::NotOwned {
            family: delta,
            table: OPLOG_TABLE,
            database: DatabaseKind::Global
        })
    );
    assert_eq!(
        build_with::<Registering<FORGETS_ITS_JOURNAL>>().map(drop),
        Err(LifecycleError::Unregistered {
            family: delta,
            table: SQUATTER_JOURNAL,
            database: DatabaseKind::Global
        })
    );
    let built = build_with::<Registering<REGISTERS_EVERYTHING_IT_OWNS>>().expect("lifecycle");
    for owned in REGISTRATIONS[REGISTERS_EVERYTHING_IT_OWNS] {
        let found = built
            .table(owned.database, owned.table)
            .expect("registered");
        assert_eq!(found.registration, *owned);
    }
}

#[test]
fn the_store_registers_one_table_only_once() {
    assert_eq!(
        LifecycleRegistry::builder(&test_registry())
            .store_table(registration(
                OPLOG_TABLE,
                DatabaseKind::Account,
                LifecycleClass::Bookkeeping
            ))
            .build()
            .map(drop),
        Err(LifecycleError::DuplicateTable {
            table: OPLOG_TABLE,
            database: DatabaseKind::Account
        })
    );
}

/// Every file under `root`, relative to it.
fn files_under(root: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("listed") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(
                    path.strip_prefix(root)
                        .expect("under the root")
                        .to_path_buf(),
                );
            }
        }
    }
    found
}

#[test]
fn every_file_of_a_data_directory_has_a_file_kind() {
    let fixture = Fixture::new("lifecycle-files");
    let registered = lifecycle(&test_registry());
    let store = fixture.open();
    let id = account(3);
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let open_files = files_under(&fixture.data());
    fixture.close(store);
    let closed_files = files_under(&fixture.data());
    assert!(!open_files.is_empty());
    for file in open_files.iter().chain(&closed_files) {
        assert!(
            registered.file_kind_of(file).is_some(),
            "{} has no file kind",
            file.display()
        );
    }
    assert!(
        registered
            .file_kind_of(Path::new(tree::SERVER_KEYS))
            .is_some_and(|kind| kind.class == Some(LifecycleClass::KeyFile))
    );
}

/// A path of `pattern`'s kind: each `<name>` segment becomes a name, kept
/// after its literal prefix, a `**` segment two.
fn sample_of(pattern: &str) -> PathBuf {
    pattern
        .split('/')
        .map(|segment| match segment.find('<') {
            _ if segment == "**" => "sample/file".to_owned(),
            Some(prefix) => format!("{}sample", &segment[..prefix]),
            None => segment.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("/")
        .into()
}

#[test]
fn every_file_kind_matches_its_own_paths_and_no_other_kind_does() {
    let registered = lifecycle(&test_registry());
    for kind in registered.file_kinds() {
        let sample = sample_of(kind.path);
        let matching: Vec<&str> = registered
            .file_kinds()
            .iter()
            .filter(|other| other.matches(&sample))
            .map(|other| other.path)
            .collect();
        assert_eq!(matching, [kind.path], "{}", sample.display());
        assert!(kind.matches(&Path::new(".").join(&sample)), "{}", kind.path);
    }
}

#[test]
fn real_paths_of_the_data_directory_have_the_file_kind_their_lifecycle_needs() {
    let registered = lifecycle(&test_registry());
    let kind_of = |path: &Path| {
        *registered
            .file_kind_of(path)
            .unwrap_or_else(|| panic!("{} has no file kind", path.display()))
    };
    let blob = "a".repeat(BLOB_ID_LEN);
    let account_directory = DatabaseName::Account(account(5))
        .relative_path()
        .parent()
        .expect("an account directory")
        .to_path_buf();
    let account_blob = kind_of(&account_directory.join("blobs/aa/aa").join(&blob));
    assert!(
        account_blob
            .lifecycle
            .deletion
            .contains(&DeletionHook::BlobCollection)
    );
    assert!(
        account_blob
            .lifecycle
            .deletion
            .contains(&DeletionHook::AccountDestruction)
    );
    let queue_blob = kind_of(&Path::new("queue/blobs").join(&blob));
    assert_eq!(
        queue_blob.lifecycle.deletion,
        [DeletionHook::OwningOp, DeletionHook::BlobCollection]
    );
    let temporary_name = format!("{TEMPORARY_PREFIX}1-2");
    for blob_write in [
        account_directory.join("blobs").join(&temporary_name),
        Path::new("queue/blobs").join(&temporary_name),
    ] {
        let kind = kind_of(&blob_write);
        assert_ne!(kind, queue_blob, "{}", blob_write.display());
        assert_eq!(
            kind.lifecycle.deletion,
            [DeletionHook::BlobCollection],
            "{}",
            blob_write.display()
        );
    }
    let spool = kind_of(Path::new("spool/0001"));
    assert!(
        spool
            .lifecycle
            .deletion
            .contains(&DeletionHook::StartupSweep)
    );
    let shadow = kind_of(Path::new("shadow/sample.db"));
    assert_eq!(
        shadow.lifecycle.retention,
        Retention::UntilEvent(LifecycleEvent::ShadowModeEnds)
    );
    let temporary = kind_of(&temporary_beside(Path::new(tree::SERVER_KEYS)));
    assert_eq!(temporary.class, None);
    assert_eq!(
        temporary.lifecycle.retention,
        Retention::UntilEvent(LifecycleEvent::ServerKeysReplaced)
    );
    for name in DatabaseName::SERVER
        .into_iter()
        .chain([DatabaseName::Account(account(5))])
    {
        let database = kind_of(&name.relative_path());
        assert_eq!(database.lifecycle.retention, Retention::FollowsContents);
        let mut wal = name.relative_path().into_os_string();
        wal.push("-wal");
        assert_eq!(kind_of(Path::new(&wal)).lifecycle, database.lifecycle);
    }
    assert_eq!(
        kind_of(Path::new("./server.keys")).class,
        Some(LifecycleClass::KeyFile)
    );
}

#[test]
fn a_file_kind_pattern_matches_whole_segments() {
    let kind = |path| FileKind {
        path,
        class: None,
        lifecycle: NOTHING_KEPT,
        note: "",
    };
    let blob = kind("queue/blobs/<blob>");
    assert!(blob.matches(Path::new("queue/blobs/abc")));
    let temporary = kind("queue/blobs/tmp-<temporary>");
    let temporary_name = format!("{TEMPORARY_PREFIX}1-2");
    assert!(temporary.matches(&Path::new("queue/blobs").join(&temporary_name)));
    assert!(!blob.matches(&Path::new("queue/blobs").join(&temporary_name)));
    assert!(!temporary.matches(Path::new("queue/blobs/abc")));
    assert!(!temporary.matches(&Path::new("queue/blobs").join(TEMPORARY_PREFIX)));
    assert!(!blob.matches(Path::new("queue/blobs")));
    assert!(!blob.matches(Path::new("queue/blobs/abc/def")));
    assert!(!blob.matches(Path::new("queue/blobsx/abc")));
    let spool = kind("spool/**");
    assert!(spool.matches(Path::new("spool/a")));
    assert!(spool.matches(Path::new("spool/a/b")));
    assert!(!spool.matches(Path::new("spool")));
    assert!(!spool.matches(Path::new("spooled/a")));
    assert!(spool.matches(Path::new("./spool/./a")));
    assert!(!spool.matches(Path::new("/spool/a")));
    assert!(!spool.matches(Path::new("spool/../spool/a")));
}

/// Copies the data directory `from` into the empty directory `to`,
/// modes included.
fn copy_data_directory(from: &Path, to: &Path) {
    let mode = std::fs::metadata(from).expect("metadata").permissions();
    std::fs::set_permissions(to, mode).expect("mode copied");
    for entry in std::fs::read_dir(from).expect("listed") {
        let entry = entry.expect("entry");
        let source = entry.path();
        let target = to.join(entry.file_name());
        let permissions = entry.metadata().expect("metadata").permissions();
        if source.is_dir() {
            std::fs::create_dir(&target).expect("directory copied");
            copy_data_directory(&source, &target);
        } else {
            std::fs::copy(&source, &target).expect("file copied");
        }
        std::fs::set_permissions(&target, permissions).expect("mode copied");
    }
}

fn deliveries(fixture: &Fixture, store: &Store) -> Vec<(String, i64)> {
    fixture
        .runtime
        .block_on(store.read(DatabaseName::Global, |connection| {
            connection
                .prepare("SELECT recipient, at FROM zeta_deliveries ORDER BY at, recipient")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        }))
        .expect("deliveries")
}

/// The last op `global.db` logged: its variant, version and payload.
fn last_op(fixture: &Fixture, store: &Store) -> (u16, u16, Vec<u8>) {
    fixture
        .runtime
        .block_on(store.read(DatabaseName::Global, |connection| {
            connection.query_row(
                "SELECT variant, version, payload FROM oplog ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
        }))
        .expect("the last op")
}

#[test]
fn a_retention_prune_replays_to_the_same_rows_at_any_later_time() {
    let day = Duration::from_secs(24 * 60 * 60);
    let millis = |duration: Duration| i64::try_from(duration.as_millis()).expect("milliseconds");
    let retention = millis(DELIVERY_HISTORY_RETENTION);
    let ages = [
        retention + millis(day) * 10,
        retention + millis(day),
        retention - millis(day),
        0,
    ];
    let original = Fixture::new("lifecycle-prune");
    let store = original.open();
    let mut recorded = batch();
    for (index, age) in ages.iter().enumerate() {
        recorded.push::<Zeta>(ZetaOp::RecordDelivery(RecordDelivery {
            recipient: format!("user{index:02}@example.com"),
            at_unix_ms: AT_UNIX_MS - age,
        }));
    }
    original
        .runtime
        .block_on(store.submit(DatabaseName::Global, recorded))
        .expect("recorded");
    original.close(store);

    let copy = Fixture::new("lifecycle-prune-copy");
    copy_data_directory(&original.data(), &copy.data());

    let store = original.open();
    let before = deliveries(&original, &store);
    let mut pruned = batch();
    pruned.push::<Zeta>(Zeta::prune_at(original.clock.now_unix_ms()));
    original
        .runtime
        .block_on(store.submit(DatabaseName::Global, pruned))
        .expect("pruned");
    let kept = deliveries(&original, &store);
    let (variant, version, payload) = last_op(&original, &store);
    original.close(store);
    let cutoff = AT_UNIX_MS - retention;
    let expected: Vec<(String, i64)> = before
        .iter()
        .filter(|(_, at)| *at >= cutoff)
        .cloned()
        .collect();
    assert_eq!(kept, expected);
    assert!(kept.len() < before.len());

    let replayed_op = Zeta::decode(variant, version, &payload).expect("the logged prune decodes");
    copy.clock.elapse(DELIVERY_HISTORY_RETENTION);
    let later = copy.clock.now_unix_ms();
    let store = copy.open();
    let at_replay = Zeta::prune_at(later);
    assert_ne!(
        at_replay, replayed_op,
        "a prune built later would cut elsewhere"
    );
    let mut replayed = Batch::new(actor(), Origin::System, later);
    replayed.push::<Zeta>(replayed_op);
    copy.runtime
        .block_on(store.submit(DatabaseName::Global, replayed))
        .expect("replayed");
    let replayed_rows = deliveries(&copy, &store);
    copy.close(store);
    assert_eq!(replayed_rows, kept);
}

#[test]
fn the_journal_of_the_test_family_is_registered_as_journal() {
    let registered = lifecycle(&test_registry());
    let attempts = registered
        .table(DatabaseKind::Global, ZETA_ATTEMPTS)
        .expect("registered");
    assert_eq!(attempts.registration.class, LifecycleClass::Journal);
}
