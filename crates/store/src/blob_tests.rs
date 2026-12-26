//! The story 1.15 matrix inside the crate: account and queue blob writes,
//! deduplication, the existence check of `prepare`, the collection with
//! its grace under a [`ManualClock`], blobs and DEK rotation, the
//! registry's refusals of blob-reference columns, and the full-disk write
//! on a size-capped file system.

use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::num::NonZeroU64;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::task::Poll;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tabellarius_crypto::{BlobError, BlobHeader, BlobId, CryptoError, IntegrityError, KeyKind};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId, QueueBlobId};
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass};
use tabellarius_types::limits::{
    BLOB_COLLECTION_GRACE, BLOB_COLLECTION_MIN_INTERVAL, STORE_BLOCKING_THREADS,
};
use tabellarius_types::{Clock, ManualClock};

use crate::blobs::{
    CollectedBlobs, CollectionSettings, TEMPORARY_PREFIX, account_blob_relative, blob_generation,
    marked_since, publish_lock,
};
use crate::lifecycle::TableLifecycle;
use crate::ops::{
    BlobKind, BlobReference, CodecError, DatabaseKind, DerivedForm, DerivedTable, JournalTable,
    OpFamily, Rebuild, StorageEffect, Table, Variant, decode_payload, encode_payload,
};
use crate::registry::{Registry, RegistryError};
use crate::test_families::TestFamilyError;
use crate::test_support::{Scratch, master_keys, runtime};
use crate::tx::{DerivedTx, Prepare, Tx};
use crate::{Batch, BlobRefusal, DatabaseName, KeyringFamily, Store, StoreError, tree};

const ACCOUNT_BLOBS: &str = "beta_account_blobs";
const QUEUE_BLOBS: &str = "beta_queue_blobs";
const START_UNIX_MS: i64 = 1_796_515_200_000;

/// An op naming one blob by its id's text form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Named {
    blob: String,
}

/// The ops of [`BlobNotes`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum BlobOp {
    /// Variant 1: records a reference to an account blob.
    KeepAccountBlob(Named),
    /// Variant 2: removes the references to an account blob.
    DropAccountBlob(Named),
    /// Variant 3: records a reference to a queue blob.
    KeepQueueBlob(Named),
    /// Variant 4: removes the references to a queue blob.
    DropQueueBlob(Named),
    /// Variant 5: a `queue.db` op whose `prepare` checks an account blob.
    MisplaceAccountBlob(Named),
    /// Variant 6: records an account blob, ignoring a refusal.
    IgnoreRefusal(Named),
    /// Variant 7: records an account blob its `prepare` never checked.
    SneakAccountBlob(Named),
    /// Variant 8: checks an account blob, then records it upper-cased.
    RecaseAccountBlob(Named),
    /// Variant 9: rewrites every reference with its own value.
    TouchAccountBlobs(Named),
}

/// A family recording blob references in an account table and a queue
/// table. It reuses [`FamilyId::TEST_BETA`] and has no fixtures, like the
/// other single-test families.
struct BlobNotes;

const fn variant(number: u16, name: &'static str, database: DatabaseKind) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database,
        storage: StorageEffect::Grows,
        derived: &[],
    }
}

fn parse_account_blob(text: &str) -> Result<BlobId, TestFamilyError> {
    text.parse()
        .map_err(|_| TestFamilyError::Rejected(format!("not a blob id: {text}")))
}

fn parse_queue_blob(text: &str) -> Result<QueueBlobId, TestFamilyError> {
    text.parse()
        .map_err(|_| TestFamilyError::Rejected(format!("not a queue blob id: {text}")))
}

impl OpFamily for BlobNotes {
    const ID: FamilyId = FamilyId::TEST_BETA;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "KeepAccountBlob", DatabaseKind::Account),
        variant(2, "DropAccountBlob", DatabaseKind::Account),
        variant(3, "KeepQueueBlob", DatabaseKind::Queue),
        variant(4, "DropQueueBlob", DatabaseKind::Queue),
        variant(5, "MisplaceAccountBlob", DatabaseKind::Queue),
        variant(6, "IgnoreRefusal", DatabaseKind::Account),
        variant(7, "SneakAccountBlob", DatabaseKind::Account),
        variant(8, "RecaseAccountBlob", DatabaseKind::Account),
        variant(9, "TouchAccountBlobs", DatabaseKind::Account),
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: ACCOUNT_BLOBS,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE beta_account_blobs (blob TEXT NOT NULL) STRICT;
                     CREATE INDEX beta_account_blobs_blob ON beta_account_blobs (blob);",
            keyed_hash: None,
        },
        Table {
            name: QUEUE_BLOBS,
            database: DatabaseKind::Queue,
            schema: "CREATE TABLE beta_queue_blobs (blob TEXT NOT NULL) STRICT;",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: ACCOUNT_BLOBS,
            database: DatabaseKind::Account,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
        TableLifecycle {
            table: QUEUE_BLOBS,
            database: DatabaseKind::Queue,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
    ];
    const BLOB_REFERENCES: &'static [BlobReference] = &[
        BlobReference {
            table: ACCOUNT_BLOBS,
            column: "blob",
            kind: BlobKind::Account,
        },
        BlobReference {
            table: QUEUE_BLOBS,
            column: "blob",
            kind: BlobKind::Queue,
        },
    ];

    type Op = BlobOp;
    type Error = TestFamilyError;

    fn variant(op: &BlobOp) -> u16 {
        match op {
            BlobOp::KeepAccountBlob(_) => 1,
            BlobOp::DropAccountBlob(_) => 2,
            BlobOp::KeepQueueBlob(_) => 3,
            BlobOp::DropQueueBlob(_) => 4,
            BlobOp::MisplaceAccountBlob(_) => 5,
            BlobOp::IgnoreRefusal(_) => 6,
            BlobOp::SneakAccountBlob(_) => 7,
            BlobOp::RecaseAccountBlob(_) => 8,
            BlobOp::TouchAccountBlobs(_) => 9,
        }
    }

    fn encode(op: &BlobOp) -> Result<Vec<u8>, CodecError> {
        match op {
            BlobOp::KeepAccountBlob(named)
            | BlobOp::DropAccountBlob(named)
            | BlobOp::KeepQueueBlob(named)
            | BlobOp::DropQueueBlob(named)
            | BlobOp::MisplaceAccountBlob(named)
            | BlobOp::IgnoreRefusal(named)
            | BlobOp::SneakAccountBlob(named)
            | BlobOp::RecaseAccountBlob(named)
            | BlobOp::TouchAccountBlobs(named) => encode_payload(named),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<BlobOp, CodecError> {
        let named = decode_payload(payload)?;
        Ok(match (variant, version) {
            (1, 1) => BlobOp::KeepAccountBlob(named),
            (2, 1) => BlobOp::DropAccountBlob(named),
            (3, 1) => BlobOp::KeepQueueBlob(named),
            (4, 1) => BlobOp::DropQueueBlob(named),
            (5, 1) => BlobOp::MisplaceAccountBlob(named),
            (6, 1) => BlobOp::IgnoreRefusal(named),
            (7, 1) => BlobOp::SneakAccountBlob(named),
            (8, 1) => BlobOp::RecaseAccountBlob(named),
            (9, 1) => BlobOp::TouchAccountBlobs(named),
            _ => return Err(CodecError::UnknownVariant { variant, version }),
        })
    }

    fn prepare(op: BlobOp, prepare: &mut Prepare<'_>) -> Result<BlobOp, TestFamilyError> {
        match &op {
            BlobOp::KeepAccountBlob(Named { blob })
            | BlobOp::MisplaceAccountBlob(Named { blob })
            | BlobOp::RecaseAccountBlob(Named { blob }) => {
                prepare.reference_account_blob(&parse_account_blob(blob)?)?;
            }
            BlobOp::KeepQueueBlob(Named { blob }) => {
                prepare.reference_queue_blob(&parse_queue_blob(blob)?)?;
            }
            BlobOp::IgnoreRefusal(Named { blob }) => {
                let _ignored = prepare.reference_account_blob(&parse_account_blob(blob)?);
            }
            BlobOp::DropAccountBlob(_)
            | BlobOp::DropQueueBlob(_)
            | BlobOp::SneakAccountBlob(_)
            | BlobOp::TouchAccountBlobs(_) => {}
        }
        Ok(op)
    }

    fn apply(op: &BlobOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        match op {
            BlobOp::KeepAccountBlob(Named { blob })
            | BlobOp::IgnoreRefusal(Named { blob })
            | BlobOp::SneakAccountBlob(Named { blob }) => {
                tx.execute("INSERT INTO beta_account_blobs (blob) VALUES (?1)", [blob])?;
            }
            BlobOp::RecaseAccountBlob(Named { blob }) => {
                tx.execute(
                    "INSERT INTO beta_account_blobs (blob) VALUES (?1)",
                    [blob.to_uppercase()],
                )?;
            }
            BlobOp::TouchAccountBlobs(_) => {
                tx.execute("UPDATE beta_account_blobs SET blob = blob", [])?;
            }
            BlobOp::DropAccountBlob(Named { blob }) => {
                tx.execute("DELETE FROM beta_account_blobs WHERE blob = ?1", [blob])?;
            }
            BlobOp::KeepQueueBlob(Named { blob }) | BlobOp::MisplaceAccountBlob(Named { blob }) => {
                tx.execute("INSERT INTO beta_queue_blobs (blob) VALUES (?1)", [blob])?;
            }
            BlobOp::DropQueueBlob(Named { blob }) => {
                tx.execute("DELETE FROM beta_queue_blobs WHERE blob = ?1", [blob])?;
            }
        }
        Ok(())
    }

    fn golden_samples() -> Vec<BlobOp> {
        Vec::new()
    }
}

fn registry() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<BlobNotes>()
            .build()
            .expect("the blob family registers"),
    )
}

fn account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN)
}

fn account_database() -> DatabaseName {
    DatabaseName::Account(account())
}

fn one(op: BlobOp) -> Batch {
    let mut batch = Batch::new(
        Actor::new(Principal::System)
            .with_reason("blob test")
            .expect("a short reason"),
        Origin::System,
        START_UNIX_MS,
    );
    batch.push::<BlobNotes>(op);
    batch
}

fn named(blob: impl ToString) -> Named {
    Named {
        blob: blob.to_string(),
    }
}

/// A store of [`registry`] in a scratch directory, with account 1
/// created, on a [`ManualClock`].
struct Fixture {
    _scratch: Option<Scratch>,
    data: PathBuf,
    clock: Arc<ManualClock>,
    runtime: tokio::runtime::Runtime,
    store: Option<Store>,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let scratch = Scratch::new(&format!("blobs-{name}"));
        let data = scratch.path().join("data");
        let keys_directory = scratch.path().to_path_buf();
        Self::open_in(Some(scratch), data, &keys_directory)
    }

    /// A store whose data directory is `data`, with the credentials in
    /// `keys_directory`.
    fn open_in(scratch: Option<Scratch>, data: PathBuf, keys_directory: &Path) -> Self {
        fs::create_dir_all(&data).expect("data directory");
        let clock = Arc::new(ManualClock::new(START_UNIX_MS));
        let runtime = runtime();
        let keys = Arc::new(master_keys(keys_directory, &[1]));
        let store = runtime
            .block_on(Store::open(
                data.clone(),
                keys,
                registry(),
                Arc::clone(&clock) as Arc<dyn Clock>,
            ))
            .expect("opened");
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, START_UNIX_MS);
        batch.push::<KeyringFamily>(store.new_account_keys(account()).expect("account keys"));
        runtime
            .block_on(store.submit(DatabaseName::Global, batch))
            .expect("account created");
        Self {
            _scratch: scratch,
            data,
            clock,
            runtime,
            store: Some(store),
        }
    }

    fn store(&self) -> &Store {
        self.store.as_ref().expect("open")
    }

    fn run<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.block_on(future)
    }

    fn account_blob(&self, plaintext: &[u8]) -> crate::WrittenBlob<BlobId> {
        self.run(
            self.store()
                .write_account_blob(account(), Cursor::new(plaintext.to_vec())),
        )
        .expect("account blob written")
    }

    fn queue_blob(&self, plaintext: &[u8]) -> crate::WrittenBlob<QueueBlobId> {
        self.run(
            self.store()
                .write_queue_blob(Cursor::new(plaintext.to_vec())),
        )
        .expect("queue blob written")
    }

    fn submit(&self, name: DatabaseName, op: BlobOp) -> Result<(), StoreError> {
        self.run(self.store().submit(name, one(op))).map(drop)
    }

    fn collect(&self, name: DatabaseName) -> CollectedBlobs {
        self.run(self.store().collect_blobs(name))
            .expect("collected")
    }

    fn collect_with(&self, name: DatabaseName, settings: CollectionSettings) -> CollectedBlobs {
        self.run(self.store().collect_blobs_with(name, settings))
            .expect("collected")
    }

    /// Writes the mark of the file at `relative` behind the collection's
    /// back.
    fn set_mark(&self, name: DatabaseName, relative: &str, first_seen_unreferenced: i64) {
        let store = self.store();
        let database = self.run(store.database(name)).expect("open");
        let relative = relative.to_owned();
        self.run(store.pool.run(move |on_pool| {
            database.write(on_pool, |transaction| {
                transaction
                    .execute(
                        "INSERT OR REPLACE INTO store_blob_marks (name, first_seen_unreferenced) VALUES (?1, ?2)",
                        (&relative, first_seen_unreferenced),
                    )
                    .map(drop)
                    .map_err(StoreError::sql(database.path()))
            })
        }))
        .expect("mark written");
    }

    fn rows(&self, name: DatabaseName, table: &str) -> Vec<String> {
        let sql = format!("SELECT blob FROM {table} ORDER BY rowid");
        self.run(self.store().read(name, move |connection| {
            connection
                .prepare(&sql)?
                .query_map([], |row| row.get(0))?
                .collect()
        }))
        .expect("read")
    }

    fn oplog_len(&self, name: DatabaseName) -> i64 {
        self.run(self.store().read(name, |connection| {
            connection.query_row("SELECT count(*) FROM oplog", [], |row| row.get(0))
        }))
        .expect("read")
    }

    fn mark(&self, name: DatabaseName, relative: &str) -> Option<i64> {
        let relative = relative.to_owned();
        self.run(
            self.store()
                .read(name, move |connection| marked_since(connection, &relative)),
        )
        .expect("read")
    }

    fn account_root(&self) -> PathBuf {
        self.data
            .join(tree::ACCOUNTS)
            .join(account().to_string())
            .join(tree::ACCOUNT_BLOBS)
    }

    fn queue_root(&self) -> PathBuf {
        self.data.join(tree::QUEUE_BLOBS)
    }

    fn open_account_blob(&self, id: BlobId) -> Result<Vec<u8>, StoreError> {
        self.run(self.store().open_account_blob(account(), id, Vec::new()))
            .map(|(_, plaintext)| plaintext)
    }

    fn open_queue_blob(&self, id: QueueBlobId) -> Result<Vec<u8>, StoreError> {
        self.run(self.store().open_queue_blob(id, Vec::new()))
            .map(|(_, plaintext)| plaintext)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            let _ = self.runtime.block_on(store.close());
        }
    }
}

/// The names of the temporary files in `directory`.
fn temporary_files(directory: &Path) -> Vec<String> {
    fs::read_dir(directory)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .filter(|name| name.starts_with(TEMPORARY_PREFIX))
                .collect()
        })
        .unwrap_or_default()
}

fn grace_ms() -> i64 {
    i64::try_from(BLOB_COLLECTION_GRACE.as_millis()).expect("the grace fits in milliseconds")
}

fn header_of(path: &Path) -> BlobHeader {
    BlobHeader::parse(&fs::read(path).expect("blob file")).expect("blob header")
}

// Account blob, queue blob

#[test]
fn an_account_blob_is_stored_private_under_its_fan_out_path_before_its_op_commits() {
    let fixture = Fixture::new("account");
    let plaintext = b"an account blob".repeat(10_000);
    let written = fixture.account_blob(&plaintext);
    assert_eq!(written.length, plaintext.len() as u64);
    assert!(!written.already_stored);

    let text = written.id.to_string();
    let path = fixture
        .account_root()
        .join(&text[..2])
        .join(&text[2..4])
        .join(&text);
    assert_eq!(
        account_blob_relative(&written.id),
        format!("{}/{}/{text}", &text[..2], &text[2..4])
    );
    let metadata = fs::metadata(&path).expect("the blob is in place before any op");
    assert_eq!(metadata.permissions().mode() & 0o777, tree::FILE_MODE);
    for directory in path.ancestors().skip(1).take(3) {
        let mode = fs::metadata(directory)
            .expect("directory")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            tree::DIRECTORY_MODE,
            "{}",
            directory.display()
        );
    }
    assert_eq!(header_of(&path).key_kind(), KeyKind::AccountDek);
    assert!(temporary_files(&fixture.account_root()).is_empty());
    assert_eq!(
        fixture.open_account_blob(written.id).expect("opened"),
        plaintext
    );

    fixture
        .submit(
            account_database(),
            BlobOp::KeepAccountBlob(named(written.id)),
        )
        .expect("the op naming the blob commits");
    assert_eq!(fixture.rows(account_database(), ACCOUNT_BLOBS), [text]);
}

#[test]
fn a_queue_blob_is_sealed_under_the_server_dek_and_named_by_a_random_id() {
    let fixture = Fixture::new("queue");
    let first = fixture.queue_blob(b"a queued body");
    let second = fixture.queue_blob(b"a queued body");
    assert_ne!(first.id, second.id, "each queue blob draws its own id");
    for written in [first, second] {
        let path = fixture.queue_root().join(written.id.to_string());
        assert_eq!(header_of(&path).key_kind(), KeyKind::ServerDek);
        assert_eq!(
            fs::metadata(&path).expect("blob").permissions().mode() & 0o777,
            tree::FILE_MODE
        );
        assert_eq!(
            fixture.open_queue_blob(written.id).expect("opened"),
            b"a queued body"
        );
    }
    assert!(temporary_files(&fixture.queue_root()).is_empty());
    fixture
        .submit(DatabaseName::Queue, BlobOp::KeepQueueBlob(named(first.id)))
        .expect("the op naming the queue blob commits");

    // A queue blob stored under another queue blob's id fails to open.
    fs::copy(
        fixture.queue_root().join(first.id.to_string()),
        fixture.queue_root().join(second.id.to_string()),
    )
    .expect("substituted");
    assert!(matches!(
        fixture.open_queue_blob(second.id),
        Err(StoreError::Blob {
            source: BlobError::Integrity(_),
            ..
        })
    ));
}

// Dedup

#[test]
fn a_blob_stored_already_is_not_rewritten_and_its_reference_is_checked_in_prepare() {
    let fixture = Fixture::new("dedup");
    let first = fixture.account_blob(b"the same content");
    let path = fixture
        .account_root()
        .join(account_blob_relative(&first.id));
    let before = fs::read(&path).expect("blob");
    let inode = fs::metadata(&path).expect("blob").ino();

    let second = fixture.account_blob(b"the same content");
    assert_eq!(second.id, first.id);
    assert!(second.already_stored);
    assert_eq!(fs::read(&path).expect("blob"), before, "not rewritten");
    assert_eq!(fs::metadata(&path).expect("blob").ino(), inode);
    assert!(temporary_files(&fixture.account_root()).is_empty());

    for written in [first, second] {
        fixture
            .submit(
                account_database(),
                BlobOp::KeepAccountBlob(named(written.id)),
            )
            .expect("each reference commits");
    }
    assert_eq!(fixture.rows(account_database(), ACCOUNT_BLOBS).len(), 2);
}

#[test]
fn an_op_naming_a_missing_blob_fails_typed_and_commits_nothing() {
    let fixture = Fixture::new("missing");
    // Stored, then removed behind the store's back: the op naming it finds
    // no file.
    let elsewhere = fixture.account_blob(b"stored");
    fs::remove_file(
        fixture
            .account_root()
            .join(account_blob_relative(&elsewhere.id)),
    )
    .expect("removed behind the store's back");
    let oplog = fixture.oplog_len(account_database());
    let failures = fixture
        .store()
        .op_failures(account_database())
        .expect("open");

    for op in [
        BlobOp::KeepAccountBlob(named(elsewhere.id)),
        BlobOp::IgnoreRefusal(named(elsewhere.id)),
    ] {
        let error = fixture
            .submit(account_database(), op)
            .expect_err("a missing blob is refused");
        assert!(
            matches!(
                &error,
                StoreError::BlobRefused {
                    database,
                    index: 0,
                    refusal: BlobRefusal::Missing {
                        kind: BlobKind::Account,
                        blob,
                    },
                    ..
                } if *database == account_database() && *blob == elsewhere.id.to_string()
            ),
            "{error:?}"
        );
    }
    assert!(fixture.rows(account_database(), ACCOUNT_BLOBS).is_empty());
    assert_eq!(fixture.oplog_len(account_database()), oplog);
    assert_eq!(
        fixture
            .store()
            .op_failures(account_database())
            .expect("open"),
        failures + 2
    );

    let queue_id = QueueBlobId::from_bytes([7; 32]);
    assert!(matches!(
        fixture.submit(DatabaseName::Queue, BlobOp::KeepQueueBlob(named(queue_id))),
        Err(StoreError::BlobRefused {
            refusal: BlobRefusal::Missing {
                kind: BlobKind::Queue,
                ..
            },
            ..
        })
    ));
}

#[test]
fn a_queue_row_cannot_name_an_account_blob() {
    let fixture = Fixture::new("misplaced");
    let written = fixture.account_blob(b"an account blob");
    let error = fixture
        .submit(
            DatabaseName::Queue,
            BlobOp::MisplaceAccountBlob(named(written.id)),
        )
        .expect_err("refused");
    assert!(
        matches!(
            &error,
            StoreError::BlobRefused {
                database: DatabaseName::Queue,
                refusal: BlobRefusal::WrongDatabase {
                    kind: BlobKind::Account,
                    database: DatabaseKind::Queue,
                    ..
                },
                ..
            }
        ),
        "{error:?}"
    );
    assert!(fixture.rows(DatabaseName::Queue, QUEUE_BLOBS).is_empty());
}

#[test]
fn a_directory_at_a_blob_path_is_refused_as_unreadable() {
    let fixture = Fixture::new("unreadable");
    let written = fixture.account_blob(b"replaced by a directory");
    let path = fixture
        .account_root()
        .join(account_blob_relative(&written.id));
    fs::remove_file(&path).expect("removed");
    fs::create_dir(&path).expect("a directory where the blob was");
    let error = fixture
        .submit(
            account_database(),
            BlobOp::KeepAccountBlob(named(written.id)),
        )
        .expect_err("refused");
    assert!(
        matches!(
            &error,
            StoreError::BlobRefused {
                refusal: BlobRefusal::Unreadable {
                    kind: BlobKind::Account,
                    blob,
                    ..
                },
                ..
            } if *blob == written.id.to_string()
        ),
        "{error:?}"
    );
    assert!(fixture.rows(account_database(), ACCOUNT_BLOBS).is_empty());
}

#[test]
fn apply_writes_into_a_reference_column_only_what_prepare_checked() {
    let fixture = Fixture::new("unchecked");
    let checked = fixture.account_blob(b"checked");
    let other = fixture.account_blob(b"stored, never checked by the op");
    fixture
        .submit(
            account_database(),
            BlobOp::KeepAccountBlob(named(checked.id)),
        )
        .expect("checked and written");
    let failures = fixture
        .store()
        .op_failures(account_database())
        .expect("open");

    for op in [
        BlobOp::SneakAccountBlob(named(other.id)),
        BlobOp::RecaseAccountBlob(named(checked.id)),
    ] {
        let error = fixture
            .submit(account_database(), op)
            .expect_err("an unchecked value is refused");
        assert!(
            matches!(
                &error,
                StoreError::BlobRefused {
                    index: 0,
                    refusal: BlobRefusal::Unchecked {
                        kind: BlobKind::Account,
                        table: ACCOUNT_BLOBS,
                        column: "blob",
                    },
                    ..
                }
            ),
            "{error:?}"
        );
    }
    assert_eq!(
        fixture
            .store()
            .op_failures(account_database())
            .expect("open"),
        failures + 2
    );
    fixture
        .submit(
            account_database(),
            BlobOp::TouchAccountBlobs(named(checked.id)),
        )
        .expect("an update leaving the value unchanged is not checked");
    assert_eq!(
        fixture.rows(account_database(), ACCOUNT_BLOBS),
        [checked.id.to_string()]
    );
}

#[test]
fn a_reference_column_its_table_lacks_is_refused_when_the_database_opens() {
    struct Misspelled;
    impl OpFamily for Misspelled {
        const ID: FamilyId = FamilyId::TEST_BETA;
        const VARIANTS: &'static [Variant] = BlobNotes::VARIANTS;
        const TABLES: &'static [Table] = BlobNotes::TABLES;
        const LIFECYCLE: &'static [TableLifecycle] = BlobNotes::LIFECYCLE;
        const BLOB_REFERENCES: &'static [BlobReference] = &[BlobReference {
            table: QUEUE_BLOBS,
            column: "blb",
            kind: BlobKind::Queue,
        }];
        type Op = BlobOp;
        type Error = TestFamilyError;
        fn variant(op: &BlobOp) -> u16 {
            BlobNotes::variant(op)
        }
        fn encode(op: &BlobOp) -> Result<Vec<u8>, CodecError> {
            BlobNotes::encode(op)
        }
        fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<BlobOp, CodecError> {
            BlobNotes::decode(variant, version, payload)
        }
        fn apply(op: &BlobOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
            BlobNotes::apply(op, tx)
        }
        fn golden_samples() -> Vec<BlobOp> {
            Vec::new()
        }
    }
    let scratch = Scratch::new("blobs-misspelled");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).expect("data directory");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<Misspelled>()
        .build()
        .expect("a lowercase identifier passes the registry");
    let opened = runtime().block_on(Store::open(
        data,
        Arc::new(master_keys(scratch.path(), &[1])),
        Arc::new(registry),
        Arc::new(ManualClock::new(START_UNIX_MS)) as Arc<dyn Clock>,
    ));
    match opened {
        Err(StoreError::BlobReferenceColumn {
            family,
            table,
            column,
            ..
        }) => {
            assert_eq!(
                (family, table, column),
                (FamilyId::TEST_BETA, QUEUE_BLOBS, "blb")
            );
        }
        Err(error) => panic!("{error:?}"),
        Ok(_) => panic!("the store opened"),
    }
}

// Collection, reuse in grace

#[test]
fn an_unreferenced_blob_is_deleted_only_after_the_grace_and_rechecked_in_that_step() {
    let fixture = Fixture::new("collection");
    let kept = fixture.account_blob(b"kept");
    let dropped = fixture.account_blob(b"dropped");
    for written in [kept, dropped] {
        fixture
            .submit(
                account_database(),
                BlobOp::KeepAccountBlob(named(written.id)),
            )
            .expect("referenced");
    }
    let dropped_relative = account_blob_relative(&dropped.id);
    let dropped_path = fixture.account_root().join(&dropped_relative);

    assert_eq!(
        fixture.collect(account_database()),
        CollectedBlobs {
            referenced: 2,
            ..CollectedBlobs::default()
        }
    );
    fixture
        .submit(
            account_database(),
            BlobOp::DropAccountBlob(named(dropped.id)),
        )
        .expect("last reference removed");

    let marked_at = fixture.clock.now_unix_ms();
    let first = fixture.collect(account_database());
    assert_eq!((first.referenced, first.marked), (1, 1), "{first:?}");
    assert_eq!(
        fixture.mark(account_database(), &dropped_relative),
        Some(marked_at)
    );

    fixture
        .clock
        .elapse(BLOB_COLLECTION_GRACE - Duration::from_millis(1));
    let inside = fixture.collect(account_database());
    assert_eq!((inside.waiting, inside.deleted_blobs), (1, 0), "{inside:?}");
    assert!(dropped_path.exists(), "kept inside the grace");

    // Past the grace, a reference recorded before the step keeps it: the
    // deleting step checks the references again.
    fixture.clock.elapse(Duration::from_millis(1));
    fixture
        .submit(
            account_database(),
            BlobOp::KeepAccountBlob(named(dropped.id)),
        )
        .expect("named again");
    let rechecked = fixture.collect(account_database());
    assert_eq!(
        (rechecked.referenced, rechecked.deleted_blobs),
        (2, 0),
        "{rechecked:?}"
    );
    assert_eq!(fixture.mark(account_database(), &dropped_relative), None);

    fixture
        .submit(
            account_database(),
            BlobOp::DropAccountBlob(named(dropped.id)),
        )
        .expect("dropped again");
    fixture.collect(account_database());
    fixture.clock.elapse(BLOB_COLLECTION_GRACE);
    let deleted = fixture.collect(account_database());
    assert_eq!(
        (deleted.referenced, deleted.deleted_blobs),
        (1, 1),
        "{deleted:?}"
    );
    assert!(!dropped_path.exists());
    assert_eq!(fixture.mark(account_database(), &dropped_relative), None);
    assert_eq!(fixture.open_account_blob(kept.id).expect("kept"), b"kept");
    assert!(
        fixture
            .account_root()
            .join(account_blob_relative(&dropped.id))
            .parent()
            .expect("fan-out")
            .is_dir(),
        "fan-out directories stay: a write may be renaming into them"
    );
}

#[test]
fn a_blob_named_again_inside_the_grace_is_kept() {
    let fixture = Fixture::new("reuse");
    let written = fixture.account_blob(b"reused");
    let relative = account_blob_relative(&written.id);
    // Written, never referenced yet: the collection marks it.
    let first = fixture.collect(account_database());
    assert_eq!(first.marked, 1);

    fixture.clock.elapse(BLOB_COLLECTION_GRACE / 2);
    let again = fixture.account_blob(b"reused");
    assert!(again.already_stored);
    fixture
        .submit(account_database(), BlobOp::KeepAccountBlob(named(again.id)))
        .expect("referenced inside the grace");
    assert_eq!(
        fixture.mark(account_database(), &relative),
        None,
        "the write naming it cleared its mark in its own transaction"
    );

    fixture
        .submit(account_database(), BlobOp::DropAccountBlob(named(again.id)))
        .expect("dropped");
    fixture.clock.elapse(BLOB_COLLECTION_GRACE);
    let later = fixture.collect(account_database());
    assert_eq!((later.marked, later.deleted_blobs), (1, 0), "{later:?}");
    assert!(fixture.account_root().join(&relative).exists());
}

#[test]
fn queue_blobs_and_temporary_files_are_collected_after_the_grace() {
    let fixture = Fixture::new("queue-collection");
    let referenced = fixture.queue_blob(b"queued");
    let orphan = fixture.queue_blob(b"never queued");
    fixture
        .submit(
            DatabaseName::Queue,
            BlobOp::KeepQueueBlob(named(referenced.id)),
        )
        .expect("referenced");
    let stale_queue = fixture
        .queue_root()
        .join(format!("{TEMPORARY_PREFIX}stopped"));
    fs::write(&stale_queue, b"partial").expect("a stopped write's temporary file");
    let stale_account = fixture
        .account_root()
        .join(format!("{TEMPORARY_PREFIX}stopped"));
    fixture.account_blob(b"makes the account blob directory");
    fs::write(&stale_account, b"partial").expect("a stopped write's temporary file");
    let unknown = fixture.queue_root().join("not-a-blob");
    fs::write(&unknown, b"left alone").expect("unknown file");

    let first = fixture.collect(DatabaseName::Queue);
    assert_eq!((first.referenced, first.marked), (1, 2), "{first:?}");
    fixture.collect(account_database());
    fixture.clock.elapse(BLOB_COLLECTION_GRACE);
    let queue = fixture.collect(DatabaseName::Queue);
    assert_eq!(
        (queue.deleted_blobs, queue.deleted_temporary),
        (1, 1),
        "{queue:?}"
    );
    let account = fixture.collect(account_database());
    assert_eq!(account.deleted_temporary, 1, "{account:?}");
    assert!(!stale_queue.exists() && !stale_account.exists());
    assert!(!fixture.queue_root().join(orphan.id.to_string()).exists());
    assert!(
        fixture
            .queue_root()
            .join(referenced.id.to_string())
            .exists()
    );
    assert!(
        unknown.exists(),
        "a file the store did not write is left alone"
    );

    assert!(matches!(
        fixture.run(fixture.store().collect_blobs(DatabaseName::Global)),
        Err(StoreError::NoBlobs {
            database: DatabaseName::Global
        })
    ));
}

#[test]
fn a_queue_blob_goes_at_once_when_no_row_names_it() {
    let fixture = Fixture::new("queue-delete");
    let queued = fixture.queue_blob(b"queued").id;
    let other = fixture.queue_blob(b"not asked for").id;
    let path = fixture.queue_root().join(queued.to_string());
    let delete = || {
        fixture
            .run(fixture.store().delete_queue_blob(queued))
            .expect("answered")
    };
    let submit = |op| fixture.submit(DatabaseName::Queue, op);

    submit(BlobOp::KeepQueueBlob(named(queued))).expect("queued");
    assert!(!delete(), "a row names it");
    assert!(path.exists());

    submit(BlobOp::DropQueueBlob(named(queued))).expect("dequeued");
    assert_eq!(fixture.collect(DatabaseName::Queue).marked, 2);
    assert!(delete());
    assert!(!path.exists());
    assert_eq!(
        fixture.mark(DatabaseName::Queue, &queued.to_string()),
        None,
        "no mark outlives its file"
    );
    assert!(delete(), "gone already");
    assert!(
        fixture.queue_root().join(other.to_string()).exists(),
        "the others wait for the collection"
    );

    let refused = submit(BlobOp::KeepQueueBlob(named(queued)));
    assert!(
        matches!(refused, Err(StoreError::BlobRefused { .. })),
        "{refused:?}"
    );
}

/// How long a test waits for what must not block, before it fails.
const PATIENCE: Duration = Duration::from_secs(60);

/// Holds the mutex `of` leads to on a thread of its own, until the returned
/// sender is dropped.
fn hold<T: Send + Sync + 'static, U: 'static>(
    owner: Arc<T>,
    of: impl FnOnce(&T) -> &Mutex<U> + Send + 'static,
) -> mpsc::Sender<()> {
    let (release, released) = mpsc::channel::<()>();
    let (holding, held) = mpsc::channel();
    std::thread::spawn(move || {
        let _guard = of(&owner).lock().expect("held");
        holding.send(()).expect("told");
        let _ = released.recv();
    });
    held.recv().expect("held");
    release
}

/// The deletion waits for the writer on a thread of the pool, one at a time:
/// more of them than the pool has threads leave the reads theirs.
#[test]
fn queue_blobs_waiting_to_be_deleted_do_not_stop_the_reads() {
    let fixture = Fixture::new("queue-delete-many");
    let count = STORE_BLOCKING_THREADS + 1;
    let blobs: Vec<QueueBlobId> = (0..count)
        .map(|_| fixture.queue_blob(b"released").id)
        .collect();
    let store = fixture.store();
    let queue = Arc::clone(&store.state().expect("open").queue);
    let writer = hold(queue, |queue| &queue.writer);
    let mut deletions: Vec<_> = blobs
        .iter()
        .map(|id| Box::pin(store.delete_queue_blob(*id)))
        .collect();
    fixture.run(async {
        // Each deletion goes as far as it can.
        std::future::poll_fn(|context| {
            for deletion in &mut deletions {
                assert!(deletion.as_mut().poll(context).is_pending());
            }
            Poll::Ready(())
        })
        .await;
        let read = store.read(DatabaseName::Queue, |connection| {
            connection.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
        });
        let read = tokio::time::timeout(PATIENCE, read).await;
        drop(writer);
        assert_eq!(read.expect("a thread was free").expect("read"), 1);
        for deletion in deletions {
            assert!(deletion.await.expect("deleted"));
        }
    });
    assert_eq!(
        fs::read_dir(fixture.queue_root()).expect("listed").count(),
        0
    );
}

/// A publication holds that lock across its syncs, and the deletion holds the
/// writer.
#[test]
fn queue_blobs_are_deleted_without_the_publishing_lock() {
    let fixture = Fixture::new("queue-delete-lock");
    let released = fixture.queue_blob(b"released").id;
    fixture.queue_blob(b"for the collection");
    let state = fixture.store().state().expect("open");
    let root = publish_lock(state, &fixture.queue_root());
    let publishing = hold(root, |lock| lock);
    let settings = CollectionSettings {
        grace: Duration::ZERO,
        min_interval: Duration::ZERO,
        ..CollectionSettings::DEFAULT
    };
    let work = async {
        let deleted = fixture.store().delete_queue_blob(released).await;
        let mut collected = 0;
        for _ in 0..2 {
            let pass = fixture
                .store()
                .collect_blobs_with(DatabaseName::Queue, settings)
                .await;
            collected += pass.expect("collected").deleted_blobs;
        }
        (deleted.expect("deleted"), collected)
    };
    // Made inside the runtime, whose timer it needs.
    let finished = fixture.run(async { tokio::time::timeout(PATIENCE, work).await });
    drop(publishing);
    assert_eq!(finished.expect("neither waits for the lock"), (true, 1));
}

#[test]
fn a_blob_deleted_since_it_was_listed_keeps_no_generation() {
    let fixture = Fixture::new("generation-gone");
    let id = fixture.queue_blob(b"queued").id;
    let path = fixture.queue_root().join(id.to_string());
    let generation = || blob_generation(&path, KeyKind::ServerDek).expect("read");
    assert!(generation().is_some());
    fixture
        .run(fixture.store().delete_queue_blob(id))
        .expect("deleted");
    assert_eq!(generation(), None);
}

#[test]
fn a_wall_clock_set_forward_deletes_nothing_before_the_monotonic_interval() {
    let fixture = Fixture::new("wall-jump");
    let written = fixture.account_blob(b"never referenced");
    let path = fixture
        .account_root()
        .join(account_blob_relative(&written.id));
    assert_eq!(fixture.collect(account_database()).marked, 1);

    fixture.clock.advance(2 * grace_ms());
    let jumped = fixture.collect(account_database());
    assert_eq!((jumped.waiting, jumped.deleted_blobs), (1, 0), "{jumped:?}");
    assert!(path.exists(), "the wall clock alone deletes nothing");

    fixture
        .clock
        .elapse(BLOB_COLLECTION_MIN_INTERVAL - Duration::from_millis(1));
    assert_eq!(fixture.collect(account_database()).deleted_blobs, 0);
    fixture.clock.elapse(Duration::from_millis(1));
    assert_eq!(fixture.collect(account_database()).deleted_blobs, 1);
    assert!(!path.exists());
}

#[test]
fn a_mark_dated_in_the_future_is_set_back_to_now() {
    let fixture = Fixture::new("future-mark");
    let written = fixture.account_blob(b"marked ahead");
    let relative = account_blob_relative(&written.id);
    let now = fixture.clock.now_unix_ms();
    fixture.set_mark(account_database(), &relative, now + grace_ms());

    let reset = fixture.collect(account_database());
    assert_eq!((reset.reset, reset.deleted_blobs), (1, 0), "{reset:?}");
    assert_eq!(fixture.mark(account_database(), &relative), Some(now));

    fixture.clock.elapse(BLOB_COLLECTION_GRACE);
    assert_eq!(fixture.collect(account_database()).deleted_blobs, 1);
}

#[test]
fn a_mark_past_the_grace_never_deletes_a_blob_a_row_names() {
    let fixture = Fixture::new("stale-mark-referenced");
    let written = fixture.account_blob(b"named");
    let relative = account_blob_relative(&written.id);
    fixture
        .submit(
            account_database(),
            BlobOp::KeepAccountBlob(named(written.id)),
        )
        .expect("referenced");
    fixture.set_mark(
        account_database(),
        &relative,
        fixture.clock.now_unix_ms() - 2 * grace_ms(),
    );
    for _ in 0..2 {
        let pass = fixture.collect(account_database());
        assert_eq!((pass.referenced, pass.deleted_blobs), (1, 0), "{pass:?}");
        fixture.clock.elapse(BLOB_COLLECTION_MIN_INTERVAL);
    }
    assert_eq!(fixture.mark(account_database(), &relative), None);
    assert_eq!(
        fixture.open_account_blob(written.id).expect("kept"),
        b"named"
    );
}

#[test]
fn a_pass_over_more_files_than_one_step_handles_every_file() {
    let fixture = Fixture::new("steps");
    let settings = CollectionSettings {
        files_per_transaction: 2,
        ..CollectionSettings::DEFAULT
    };
    let kept = fixture.account_blob(b"kept");
    fixture
        .submit(account_database(), BlobOp::KeepAccountBlob(named(kept.id)))
        .expect("referenced");
    let orphans: Vec<BlobId> = (0..5)
        .map(|number| {
            fixture
                .account_blob(format!("orphan {number}").as_bytes())
                .id
        })
        .collect();
    let first = fixture.collect_with(account_database(), settings);
    assert_eq!(
        (first.referenced, first.marked),
        (1, orphans.len() as u64),
        "{first:?}"
    );
    fixture.clock.elapse(BLOB_COLLECTION_GRACE);
    let second = fixture.collect_with(account_database(), settings);
    assert_eq!(second.deleted_blobs, orphans.len() as u64, "{second:?}");
    for orphan in &orphans {
        assert!(
            !fixture
                .account_root()
                .join(account_blob_relative(orphan))
                .exists()
        );
    }
    assert_eq!(fixture.open_account_blob(kept.id).expect("kept"), b"kept");
}

#[test]
fn a_mark_whose_file_is_gone_is_dropped() {
    let fixture = Fixture::new("stale-mark");
    let written = fixture.account_blob(b"vanishing");
    let relative = account_blob_relative(&written.id);
    fixture.collect(account_database());
    assert!(fixture.mark(account_database(), &relative).is_some());
    fs::remove_file(fixture.account_root().join(&relative)).expect("removed");
    fixture.collect(account_database());
    assert_eq!(fixture.mark(account_database(), &relative), None);
}

// Keys

#[test]
fn blobs_follow_dek_rotation_and_queue_blobs_hold_their_server_dek_generation() {
    let fixture = Fixture::new("rotation");
    let old = fixture.account_blob(b"under generation 1");
    let generation = fixture
        .run(fixture.store().rotate_account_dek(
            account(),
            Actor::new(Principal::System),
            Origin::System,
            START_UNIX_MS,
        ))
        .expect("rotated");
    let new = fixture.account_blob(b"under generation 2");
    let header = header_of(&fixture.account_root().join(account_blob_relative(&new.id)));
    assert_eq!(header.key_generation(), generation);
    assert_eq!(
        fixture.open_account_blob(old.id).expect("old"),
        b"under generation 1"
    );
    assert_eq!(
        fixture.open_account_blob(new.id).expect("new"),
        b"under generation 2"
    );

    let queued = fixture.queue_blob(b"under server generation 1");
    fixture
        .submit(DatabaseName::Queue, BlobOp::KeepQueueBlob(named(queued.id)))
        .expect("queued");
    let first = header_of(&fixture.queue_root().join(queued.id.to_string())).key_generation();
    fixture
        .run(fixture.store().rotate_server_dek())
        .expect("server DEK rotated");
    let refused = fixture
        .run(fixture.store().retire_server_dek(first))
        .expect_err("a queue blob is sealed under it");
    assert!(
        matches!(refused, StoreError::ServerDekNotRetirable { generation, .. } if generation == first),
        "{refused:?}"
    );
    assert_eq!(
        fixture.open_queue_blob(queued.id).expect("still opens"),
        b"under server generation 1"
    );

    fixture
        .submit(DatabaseName::Queue, BlobOp::DropQueueBlob(named(queued.id)))
        .expect("dequeued");
    fixture.collect(DatabaseName::Queue);
    fixture.clock.elapse(BLOB_COLLECTION_GRACE);
    assert_eq!(fixture.collect(DatabaseName::Queue).deleted_blobs, 1);
    fixture
        .run(fixture.store().retire_server_dek(first))
        .expect("no queue blob names it any more");
}

// Registry

#[test]
fn blob_reference_columns_a_family_cannot_hold_are_refused() {
    struct Misplaced<const SHAPE: usize>;
    const SHAPES: [BlobReference; 4] = [
        // An account blob in `queue.db`.
        BlobReference {
            table: QUEUE_BLOBS,
            column: "blob",
            kind: BlobKind::Account,
        },
        // A table the family does not own.
        BlobReference {
            table: "alpha_widgets",
            column: "label",
            kind: BlobKind::Account,
        },
        BlobReference {
            table: ACCOUNT_BLOBS,
            column: "Blob; DROP",
            kind: BlobKind::Account,
        },
        BlobReference {
            table: ACCOUNT_BLOBS,
            column: "blob",
            kind: BlobKind::Queue,
        },
    ];
    impl<const SHAPE: usize> OpFamily for Misplaced<SHAPE> {
        const ID: FamilyId = FamilyId::TEST_BETA;
        const VARIANTS: &'static [Variant] = BlobNotes::VARIANTS;
        const TABLES: &'static [Table] = BlobNotes::TABLES;
        const BLOB_REFERENCES: &'static [BlobReference] = &[SHAPES[SHAPE]];
        type Op = BlobOp;
        type Error = TestFamilyError;
        fn variant(op: &BlobOp) -> u16 {
            BlobNotes::variant(op)
        }
        fn encode(op: &BlobOp) -> Result<Vec<u8>, CodecError> {
            BlobNotes::encode(op)
        }
        fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<BlobOp, CodecError> {
            BlobNotes::decode(variant, version, payload)
        }
        fn apply(op: &BlobOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
            BlobNotes::apply(op, tx)
        }
        fn golden_samples() -> Vec<BlobOp> {
            Vec::new()
        }
    }
    fn refused<F: OpFamily>() -> RegistryError {
        match Registry::builder().family::<F>().build() {
            Ok(_) => panic!("the registry was built"),
            Err(error) => error,
        }
    }
    let errors = [
        refused::<Misplaced<0>>(),
        refused::<Misplaced<1>>(),
        refused::<Misplaced<2>>(),
        refused::<Misplaced<3>>(),
    ];
    for (error, shape) in errors.iter().zip(&SHAPES) {
        assert!(
            matches!(
                error,
                RegistryError::BlobReference { table, column, kind, .. }
                    if *table == shape.table && *column == shape.column && *kind == shape.kind
            ),
            "{error:?}"
        );
    }

    struct Twice;
    impl OpFamily for Twice {
        const ID: FamilyId = FamilyId::TEST_BETA;
        const VARIANTS: &'static [Variant] = BlobNotes::VARIANTS;
        const TABLES: &'static [Table] = BlobNotes::TABLES;
        const BLOB_REFERENCES: &'static [BlobReference] =
            &[BlobNotes::BLOB_REFERENCES[0], BlobNotes::BLOB_REFERENCES[0]];
        type Op = BlobOp;
        type Error = TestFamilyError;
        fn variant(op: &BlobOp) -> u16 {
            BlobNotes::variant(op)
        }
        fn encode(op: &BlobOp) -> Result<Vec<u8>, CodecError> {
            BlobNotes::encode(op)
        }
        fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<BlobOp, CodecError> {
            BlobNotes::decode(variant, version, payload)
        }
        fn apply(op: &BlobOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
            BlobNotes::apply(op, tx)
        }
        fn golden_samples() -> Vec<BlobOp> {
            Vec::new()
        }
    }
    assert!(matches!(
        refused::<Twice>(),
        RegistryError::BlobReference {
            reason: "it is registered twice",
            ..
        }
    ));
}

#[test]
fn blob_references_on_derived_or_journal_tables_are_refused() {
    const DERIVED_NOTES: &str = "beta_derived_notes";
    const JOURNAL_NOTES: &str = "beta_journal_notes";
    const SHAPES: [BlobReference; 2] = [
        BlobReference {
            table: DERIVED_NOTES,
            column: "blob",
            kind: BlobKind::Account,
        },
        BlobReference {
            table: JOURNAL_NOTES,
            column: "blob",
            kind: BlobKind::Account,
        },
    ];
    fn rebuild(_: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
        Ok(())
    }
    struct Beside<const SHAPE: usize>;
    impl<const SHAPE: usize> OpFamily for Beside<SHAPE> {
        const ID: FamilyId = FamilyId::TEST_BETA;
        const VARIANTS: &'static [Variant] = BlobNotes::VARIANTS;
        const TABLES: &'static [Table] = BlobNotes::TABLES;
        const DERIVED: &'static [DerivedTable<TestFamilyError>] = &[DerivedTable {
            name: DERIVED_NOTES,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE beta_derived_notes (blob TEXT NOT NULL) STRICT;",
            builder: "beta-derived-notes",
            builder_version: 1,
            rebuild: Rebuild::AtOnce(rebuild),
            companions: &[],
            form: DerivedForm::Rows,
            carried_by: &[],
        }];
        const JOURNAL: &'static [JournalTable] = &[JournalTable {
            name: JOURNAL_NOTES,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE beta_journal_notes (blob TEXT NOT NULL) STRICT;",
        }];
        const BLOB_REFERENCES: &'static [BlobReference] = &[SHAPES[SHAPE]];
        type Op = BlobOp;
        type Error = TestFamilyError;
        fn variant(op: &BlobOp) -> u16 {
            BlobNotes::variant(op)
        }
        fn encode(op: &BlobOp) -> Result<Vec<u8>, CodecError> {
            BlobNotes::encode(op)
        }
        fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<BlobOp, CodecError> {
            BlobNotes::decode(variant, version, payload)
        }
        fn apply(op: &BlobOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
            BlobNotes::apply(op, tx)
        }
        fn golden_samples() -> Vec<BlobOp> {
            Vec::new()
        }
    }
    fn refused<F: OpFamily>() -> RegistryError {
        match Registry::builder().family::<F>().build() {
            Ok(_) => panic!("the registry was built"),
            Err(error) => error,
        }
    }
    for (error, shape) in [refused::<Beside<0>>(), refused::<Beside<1>>()]
        .iter()
        .zip(&SHAPES)
    {
        assert!(
            matches!(
                error,
                RegistryError::BlobReference { table, .. } if *table == shape.table
            ),
            "{error:?}"
        );
    }
}

// Full disk

/// The environment variable naming a size-capped file system for the
/// full-disk tests; `scripts/check.sh` mounts one.
const SMALL_FS: &str = "TABELLARIUS_SMALL_FS";
/// Set by `scripts/check.sh` so the full-disk tests fail, rather than
/// skip, without [`SMALL_FS`]; the `CI` variable has the same effect.
const REQUIRE_SMALL_FS: &str = "TABELLARIUS_REQUIRE_SMALL_FS";

/// The size-capped file system, for as long as the guard is held: a test
/// that fills it would leave no room to another. `None` skips the test.
fn small_fs() -> Option<(PathBuf, MutexGuard<'static, ()>)> {
    static IN_USE: Mutex<()> = Mutex::new(());
    let Some(small_fs) = std::env::var_os(SMALL_FS) else {
        let required =
            std::env::var_os(REQUIRE_SMALL_FS).is_some() || std::env::var_os("CI").is_some();
        assert!(
            !required,
            "{SMALL_FS} must name a size-capped file system: scripts/check.sh mounts one"
        );
        eprintln!("skipped: {SMALL_FS} is not set; scripts/check.sh runs this test");
        return None;
    };
    let alone = IN_USE.lock().unwrap_or_else(PoisonError::into_inner);
    Some((small_fs.into(), alone))
}

/// Fills the file system holding `directory` until a write fails with no
/// space left, then frees the last `leave` bytes; returns the filler.
fn fill(directory: &Path, leave: u64) -> PathBuf {
    let filler = directory.join("filler");
    let mut file = fs::File::create(&filler).expect("filler");
    let block = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        match file.write(&block) {
            Ok(0) => break,
            Ok(count) => written += count as u64,
            Err(error) if error.kind() == io::ErrorKind::StorageFull => break,
            Err(error) => panic!("filling failed: {error}"),
        }
    }
    file.set_len(written.saturating_sub(leave))
        .expect("space freed");
    file.sync_all().expect("filler synced");
    filler
}

fn is_storage_full(error: &StoreError) -> bool {
    let io_error = match error {
        StoreError::Blob {
            source: BlobError::Io(source),
            ..
        } => source,
        StoreError::Io { source, .. } => source,
        _ => return false,
    };
    io_error.kind() == io::ErrorKind::StorageFull
}

/// What a commit really meets there, through the encrypting VFS.
#[test]
fn a_commit_on_a_full_disk_says_that_the_disk_is_full() {
    let Some((small_fs, _alone)) = small_fs() else {
        return;
    };
    let base = small_fs.join(format!("full-commit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("test directory on the small file system");
    let keys = Scratch::new("blobs-full-commit-keys");
    let fixture = Fixture::open_in(None, base.join("data"), keys.path());
    let blob = fixture.account_blob(b"stored before");
    let filler = fill(&base, 0);
    let commit = || fixture.submit(account_database(), BlobOp::KeepAccountBlob(named(blob.id)));
    // What is left of the last pages takes some of them.
    let error = (0..1_000).find_map(|_| commit().err());
    let error = error.expect("no space left");
    assert!(matches!(error, StoreError::Vfs { .. }), "{error:?}");
    assert!(error.is_disk_full(), "{error:?}");
    fs::remove_file(filler).expect("space back");
    commit().expect("committed once there is space");
    drop(fixture);
    let _ = fs::remove_dir_all(&base);
}

/// A key may come back and a newer build may start: that is no damage.
#[test]
fn a_blob_is_damaged_when_it_is_not_what_was_sealed_and_only_then() {
    let of = |source| StoreError::Blob {
        path: PathBuf::from("a blob"),
        source,
    };
    assert!(of(BlobError::Integrity(IntegrityError::NoChunk)).is_blob_damaged());
    for source in [
        BlobError::Key(CryptoError::EmptyKeyring(KeyKind::ServerDek)),
        BlobError::UnknownVersion(9),
        BlobError::UnknownAlgorithm(9),
        BlobError::UnknownKind(9),
        BlobError::Io(io::ErrorKind::NotFound.into()),
    ] {
        let error = of(source);
        assert!(!error.is_blob_damaged(), "{error:?}");
    }
}

/// A plaintext that opens the file it is written to, then fails.
struct OpensItsFile {
    directory: PathBuf,
    before: io::Take<io::Repeat>,
    opened: mpsc::Sender<fs::File>,
}

impl Read for OpensItsFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.before.read(buffer)?;
        if read > 0 {
            return Ok(read);
        }
        for name in temporary_files(&self.directory) {
            let file = fs::File::open(self.directory.join(name))?;
            assert!(file.metadata()?.len() > 0, "nothing is written yet");
            self.opened.send(file).expect("the test waits");
        }
        Err(io::ErrorKind::ConnectionReset.into())
    }
}

/// Another process may have the file open: one that starts has every file of
/// the server until it runs its own program.
#[test]
fn a_blob_write_that_fails_gives_its_room_back_at_once() {
    let fixture = Fixture::new("room-back");
    fixture.queue_blob(b"makes the directory");
    let (opened, held) = mpsc::channel();
    let plaintext = OpensItsFile {
        directory: fixture.queue_root(),
        before: io::repeat(0x5a).take(1024 * 1024),
        opened,
    };
    let written = fixture.run(fixture.store().write_queue_blob(plaintext));
    written.expect_err("the plaintext failed");
    let held: Vec<_> = held.iter().collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].metadata().expect("read").blocks(), 0);
}

/// A plaintext longer than the space the filler leaves.
fn large_plaintext() -> impl Read + Send + 'static {
    io::repeat(0x5a).take(8 * 1024 * 1024)
}

#[test]
fn a_blob_write_on_a_full_disk_fails_typed_and_leaves_nothing() {
    let Some((small_fs, _alone)) = small_fs() else {
        return;
    };
    let base = small_fs.join(format!("full-disk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("test directory on the small file system");
    let keys = Scratch::new("blobs-full-disk-keys");
    let fixture = Fixture::open_in(None, base.join("data"), keys.path());
    let small = fixture.account_blob(b"fits");
    let queued = fixture.queue_blob(b"fits too");
    let rows_before = fixture.rows(account_database(), ACCOUNT_BLOBS);

    let filler = fill(&base, 256 * 1024);
    let error = fixture
        .run(
            fixture
                .store()
                .write_account_blob(account(), large_plaintext()),
        )
        .expect_err("no space left");
    assert!(is_storage_full(&error), "{error:?}");
    let error = fixture
        .run(fixture.store().write_queue_blob(large_plaintext()))
        .expect_err("no space left");
    assert!(is_storage_full(&error), "{error:?}");
    assert!(temporary_files(&fixture.account_root()).is_empty());
    assert!(temporary_files(&fixture.queue_root()).is_empty());
    let queue_files: Vec<_> = fs::read_dir(fixture.queue_root())
        .expect("queue blobs")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    assert_eq!(queue_files, [queued.id.to_string()], "nothing renamed");
    let (_, blob_id_key) = fixture
        .run(fixture.store().account_blob_keys(account()))
        .expect("account keys");
    let refused_id = BlobId::compute(&blob_id_key, large_plaintext()).expect("blob id");
    let refused_relative = account_blob_relative(&refused_id);
    let small_relative = account_blob_relative(&small.id);
    for created in Path::new(&refused_relative).ancestors() {
        if created.as_os_str().is_empty() || Path::new(&small_relative).starts_with(created) {
            continue;
        }
        assert!(
            !fixture.account_root().join(created).exists(),
            "{} was created",
            created.display()
        );
    }
    assert_eq!(fixture.rows(account_database(), ACCOUNT_BLOBS), rows_before);

    fs::remove_file(&filler).expect("space back");
    let written = fixture
        .run(
            fixture
                .store()
                .write_account_blob(account(), large_plaintext()),
        )
        .expect("written once there is space");
    fixture
        .submit(
            account_database(),
            BlobOp::KeepAccountBlob(named(written.id)),
        )
        .expect("committed");
    assert_eq!(fixture.open_account_blob(small.id).expect("small"), b"fits");
    drop(fixture);
    let _ = fs::remove_dir_all(&base);
}
