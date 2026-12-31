//! The sample of Shadow mode: its key, its files, its end, and what does not
//! have it.

use std::collections::BTreeSet;
use std::fs;
use std::future::poll_fn;
use std::io::Cursor;
use std::path::PathBuf;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use tabellarius_crypto::{BlobHeader, BlobId, KeyKind};
use tabellarius_types::actor::Origin;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::family::FamilyId;

use crate::account_tests::{AT_UNIX_MS, Fixture, account, actor, batch};
use crate::blobs::CollectionSettings;
use crate::consumers::Consumer;
use crate::keyring::{DestroyShadowDek, KeyringFamily, KeyringOp};
use crate::ops::{
    BlobReference, CodecError, DatabaseKind, OpFamily, StorageEffect, Table, Variant,
};
use crate::registry::{Registry, RegistryError};
use crate::test_families::{
    Alpha, AlphaOp, Beta, BetaOp, Note, RejectWidget, TestFamilyError, ZETA_ATTEMPTS, ZETA_SAMPLES,
    Zeta,
};
use crate::test_support::test_registry;
use crate::tx::Tx;
use crate::{
    DatabaseName, LifecycleRegistry, PausePoint, ShadowBegun, ShadowEnded, Store, StoreError,
};

const SAMPLE: DatabaseName = DatabaseName::Shadow;
const GLOBAL: DatabaseName = DatabaseName::Global;
const TEXT: &[u8] = b"Subject: a message of the sample\r\n\r\nnobody else may read it\r\n";
const PAUSE: Duration = Duration::from_secs(30);

impl Fixture {
    fn begin(&self, store: &Store) -> ShadowBegun {
        let begun = self.begin_and_be_cut(store);
        self.runtime.block_on(store.shadow_began()).expect("noted");
        begun
    }

    fn begin_and_be_cut(&self, store: &Store) -> ShadowBegun {
        self.runtime
            .block_on(store.begin_shadow(actor(), Origin::System, AT_UNIX_MS))
            .expect("begun")
    }

    /// What the blob `id` of [`TEXT`] has.
    fn look(&self, store: &Store, id: BlobId) -> Result<Vec<u8>, StoreError> {
        let size = TEXT.len() as u64;
        let read = store.look_at_shadow_blob(id, size, (), |bytes, ()| Ok(bytes.at(0)?.to_vec()));
        self.runtime.block_on(read)
    }

    fn keep_message(&self, store: &Store) -> BlobId {
        self.runtime.block_on(async {
            let written = store.write_shadow_blob(Cursor::new(TEXT)).await;
            let id = written.expect("a blob").id;
            add_row(store, Some(id)).await.expect("a row");
            id
        })
    }

    fn rows(&self, store: &Store) -> i64 {
        self.count(
            store,
            SAMPLE,
            &format!("SELECT count(*) FROM {ZETA_SAMPLES}"),
        )
    }

    fn end(&self, store: &Store) -> Result<ShadowEnded, StoreError> {
        self.runtime.block_on(end(store))
    }

    /// The files under `shadow/`.
    fn files(&self) -> BTreeSet<PathBuf> {
        files_in(self.data().join("shadow"))
    }
}

fn files_in(directory: PathBuf) -> BTreeSet<PathBuf> {
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(directory).expect("listed") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files.extend(files_in(path));
        } else {
            files.insert(path);
        }
    }
    files
}

async fn end(store: &Store) -> Result<ShadowEnded, StoreError> {
    let ending = store.stop_shadow().await?;
    store.end_shadow(ending, kept(0)).await
}

async fn add_row(store: &Store, blob: Option<BlobId>) -> Result<(), StoreError> {
    let blob = blob.map(|blob| blob.to_string());
    let sql = format!("INSERT INTO {ZETA_SAMPLES} (blob) VALUES (?1)");
    let write = store.write_shadow::<Zeta, _>(move |tx| Ok(tx.execute(&sql, [blob])?));
    write.await.map(drop)
}

/// What a mode with `rows` rows leaves in `global.db`.
fn kept(rows: i64) -> crate::Batch {
    let mut batch = batch();
    let text = format!("{rows} rows");
    batch.push::<Beta>(BetaOp::AddNote(Note { text }));
    batch
}

/// What `first` and `second` give, the first polled first.
async fn both<A, B>(first: impl Future<Output = A>, second: impl Future<Output = B>) -> (A, B) {
    let (mut first, mut second) = (pin!(first), pin!(second));
    let (mut left, mut right) = (None, None);
    poll_fn(|context| {
        if left.is_none()
            && let Poll::Ready(value) = first.as_mut().poll(context)
        {
            left = Some(value);
        }
        if right.is_none()
            && let Poll::Ready(value) = second.as_mut().poll(context)
        {
            right = Some(value);
        }
        match (left.take(), right.take()) {
            (Some(left), Some(right)) => Poll::Ready((left, right)),
            (one, other) => {
                (left, right) = (one, other);
                Poll::Pending
            }
        }
    })
    .await
}

fn is_missing<T>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::NoShadowSample))
}

#[test]
fn the_sample_is_there_from_its_beginning_to_its_end_and_under_its_own_key() {
    let fixture = Fixture::new("shadow-life");
    let store = fixture.open();
    let wait = |future| fixture.runtime.block_on(future);
    assert!(is_missing(wait(add_row(&store, None))));
    assert!(is_missing(fixture.end(&store)));
    assert!(fixture.files().is_empty());

    assert_eq!(fixture.begin(&store), ShadowBegun::Now);
    assert_eq!(fixture.begin(&store), ShadowBegun::Before);
    let id = fixture.keep_message(&store);
    let twice = fixture.keep_message(&store);
    assert_ne!(id, twice, "two files, either of which can go");
    assert_eq!(fixture.look(&store, id).expect("opened"), TEXT);

    let blob = fixture.data().join("shadow/blobs").join(id.to_string());
    let sealed = fs::read(&blob).expect("read");
    let header = BlobHeader::parse(&sealed).expect("a header");
    assert_eq!(header.key_kind(), KeyKind::ShadowDek);
    let secret = &TEXT[..24];
    for file in fixture.files() {
        let bytes = fs::read(&file).expect("read");
        assert!(!bytes.windows(secret.len()).any(|part| part == secret));
    }
    fixture.close(store);

    let store = fixture.open();
    assert_eq!(fixture.begin(&store), ShadowBegun::Before);
    assert_eq!(fixture.rows(&store), 2, "a restart keeps it");
    let ended = fixture.end(&store).expect("ended");
    assert!(ended.files_left.is_none());
    assert_eq!(fixture.files(), BTreeSet::new());
    let keys = "SELECT count(*) FROM keyring_keys WHERE owner = 'shadow'";
    assert_eq!(fixture.count(&store, GLOBAL, keys), 0);
    assert!(is_missing(fixture.runtime.block_on(add_row(&store, None))));
    assert!(is_missing(fixture.look(&store, id)));

    assert_eq!(fixture.begin(&store), ShadowBegun::Now);
    assert_eq!(fixture.rows(&store), 0, "another mode, another sample");
    fixture.close(store);
}

#[test]
fn an_end_keeps_what_every_write_before_it_left() {
    let fixture = Fixture::new("shadow-last-write");
    let store = fixture.open();
    fixture.begin(&store);
    let sql = format!("INSERT INTO {ZETA_SAMPLES} (blob) VALUES (NULL)");
    let slow = store.write_shadow::<Zeta, _>(move |tx| {
        std::thread::sleep(Duration::from_millis(200));
        Ok(tx.execute(&sql, ())?)
    });
    let end = async {
        let ending = store.stop_shadow().await.expect("stopped");
        let rows = store.read(SAMPLE, |connection| {
            let sql = format!("SELECT count(*) FROM {ZETA_SAMPLES}");
            connection.query_row(&sql, [], |row| row.get(0))
        });
        let rows = rows.await.expect("read");
        store.end_shadow(ending, kept(rows)).await
    };
    let (written, ended) = fixture.runtime.block_on(async { both(slow, end).await });
    written.expect("written");
    ended.expect("ended");
    let kept = "SELECT count(*) FROM beta_notes WHERE text = '1 rows'";
    assert_eq!(fixture.count(&store, GLOBAL, kept), 1);
    fixture.close(store);
}

#[test]
fn a_mode_whose_end_fails_goes_on() {
    let fixture = Fixture::new("shadow-no-end");
    let store = fixture.open();
    fixture.begin(&store);
    let wait = |future| fixture.runtime.block_on(future);
    drop(wait(store.stop_shadow()).expect("stopped"));
    fixture.keep_message(&store);
    let ending = fixture.runtime.block_on(store.stop_shadow());
    let mut failing = batch();
    failing.push::<Alpha>(AlphaOp::RejectWidget(RejectWidget {
        reason: "not now".to_owned(),
    }));
    let failed = store.end_shadow(ending.expect("stopped"), failing);
    let failed = fixture.runtime.block_on(failed);
    assert!(matches!(failed, Err(StoreError::OpFailed { .. })));
    fixture.keep_message(&store);
    assert_eq!(fixture.rows(&store), 2);
    fixture.close(store);
}

/// The process stops once the key is destroyed: the next one removes the files.
#[test]
fn an_end_stopped_before_it_removed_a_file_is_finished_by_the_next_open() {
    let fixture = Fixture::new("shadow-stopped-end");
    let store = fixture.open();
    fixture.begin(&store);
    fixture.keep_message(&store);
    let mut destroyed = batch();
    destroyed.push::<KeyringFamily>(KeyringOp::DestroyShadowDek(DestroyShadowDek {}));
    let destroyed = store.submit(GLOBAL, destroyed);
    fixture.runtime.block_on(destroyed).expect("committed");
    fixture.close(store);
    assert!(!fixture.files().is_empty());

    let store = fixture.open();
    assert_eq!(fixture.files(), BTreeSet::new());
    assert!(is_missing(fixture.runtime.block_on(add_row(&store, None))));
    assert_eq!(fixture.begin(&store), ShadowBegun::Now);
    assert_eq!(fixture.rows(&store), 0);
    fixture.close(store);
}

/// What reads the sample while it ends is let go, and a new one waits for it.
#[test]
fn a_read_under_way_does_not_keep_a_sample_that_ends() {
    let fixture = Fixture::new("shadow-read");
    let store = fixture.open();
    fixture.begin(&store);
    fixture.keep_message(&store);
    let read = store.read(SAMPLE, |connection| {
        std::thread::sleep(Duration::from_millis(300));
        let sql = format!("SELECT count(*) FROM {ZETA_SAMPLES}");
        connection.query_row(&sql, [], |row| row.get::<_, i64>(0))
    });
    let end = async {
        let ended = end(&store).await;
        ended.expect("ended");
        let begun = store.begin_shadow(actor(), Origin::System, AT_UNIX_MS);
        begun.await.expect("begun again")
    };
    let (read, begun) = fixture.runtime.block_on(async { both(read, end).await });
    assert_eq!(read.expect("read"), 1);
    assert_eq!(begun, ShadowBegun::Now);
    fixture.keep_message(&store);
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(fixture.rows(&store), 1, "the new sample lost nothing");
    fixture.close(store);
}

#[test]
fn a_damaged_sample_ends_and_stops_nothing_else() {
    let fixture = Fixture::new("shadow-damaged");
    let store = fixture.open();
    fixture.begin(&store);
    fixture.keep_message(&store);
    fixture.close(store);
    fs::write(fixture.data().join("shadow/sample.db"), [7u8; 8192]).expect("damaged");

    let store = fixture.open();
    let failed = fixture.runtime.block_on(add_row(&store, None));
    assert!(failed.is_err() && !is_missing(failed));
    fixture.create_account(&store, account(1));
    fixture.keep_note(&store, account(1), "mail goes on");
    assert!(store.writers_alive().expect("open"));
    fixture.end(&store).expect("ended");
    assert_eq!(fixture.files(), BTreeSet::new());
    fixture.close(store);
}

/// One that is killed before the sample has what it begins with is told from one
/// that is restored.
#[test]
fn a_beginning_that_is_cut_is_known_until_it_is_whole() {
    let fixture = Fixture::new("shadow-cut");
    let store = fixture.open();
    assert_eq!(fixture.begin_and_be_cut(&store), ShadowBegun::Now);
    fixture.close(store);
    for _ in 0..2 {
        let store = fixture.open();
        assert_eq!(fixture.begin_and_be_cut(&store), ShadowBegun::Cut);
        fixture.close(store);
    }
    // Killed before the sample was made, with its key there already.
    fs::remove_file(fixture.data().join("shadow/sample.db")).expect("not made yet");
    let store = fixture.open();
    assert_eq!(fixture.begin(&store), ShadowBegun::Cut);
    assert_eq!(fixture.begin(&store), ShadowBegun::Before);
    fixture.end(&store).expect("ended");
    assert_eq!(fixture.files(), BTreeSet::new());
    fixture.close(store);
}

/// A backup has the key and not the sample: a restored server begins with none.
#[test]
fn a_directory_restored_without_its_sample_has_an_empty_one() {
    let fixture = Fixture::new("shadow-restored");
    let store = fixture.open();
    fixture.begin(&store);
    fixture.keep_message(&store);
    fixture.close(store);
    fs::remove_dir_all(fixture.data().join("shadow")).expect("left out");

    let store = fixture.open();
    assert_eq!(fixture.begin(&store), ShadowBegun::Before);
    assert_eq!(fixture.rows(&store), 0);
    fixture.keep_message(&store);
    fixture.close(store);
}

#[test]
fn a_write_reaches_its_own_tables_of_the_sample_and_is_whole_or_absent() {
    let fixture = Fixture::new("shadow-writes");
    let store = fixture.open();
    fixture.begin(&store);
    let failed = store.write_shadow::<Zeta, ()>(|tx| {
        tx.execute(
            &format!("INSERT INTO {ZETA_SAMPLES} (blob) VALUES (NULL)"),
            (),
        )?;
        Err(TestFamilyError::MissingId)
    });
    let failed = fixture.runtime.block_on(failed);
    assert!(matches!(failed, Err(StoreError::ShadowWrite(_))));
    let foreign = store.write_shadow::<Zeta, _>(|tx| Ok(tx.execute("DELETE FROM oplog", ())?));
    let foreign = fixture.runtime.block_on(foreign);
    assert!(matches!(foreign, Err(StoreError::ShadowWrite(_))));
    let other = format!("INSERT INTO {ZETA_ATTEMPTS} (recipient, at) VALUES ('', 0)");
    let other = store.write_shadow::<Zeta, _>(move |tx| Ok(tx.execute(&other, ())?));
    assert!(
        fixture.runtime.block_on(other).is_err(),
        "not of the sample"
    );
    assert_eq!(fixture.rows(&store), 0);
    fixture.close(store);
}

#[test]
fn a_blob_goes_with_its_last_row_and_one_without_a_row_is_collected() {
    let fixture = Fixture::new("shadow-blobs");
    let store = fixture.open();
    fixture.begin(&store);
    let named = fixture.keep_message(&store);
    let delete = || fixture.runtime.block_on(store.delete_shadow_blob(named));
    assert!(!delete().expect("looked at"), "a row names it");
    let orphan = store.write_shadow_blob(Cursor::new(TEXT));
    let orphan = fixture.runtime.block_on(orphan).expect("written").id;
    let blob = |id: BlobId| fixture.data().join("shadow/blobs").join(id.to_string());
    let settings = CollectionSettings {
        grace: Duration::ZERO,
        min_interval: Duration::ZERO,
        ..CollectionSettings::DEFAULT
    };
    for _ in 0..2 {
        let collected = store.collect_blobs_with(SAMPLE, settings);
        fixture.runtime.block_on(collected).expect("collected");
    }
    assert!(blob(named).exists() && !blob(orphan).exists());
    let forget = format!("DELETE FROM {ZETA_SAMPLES}");
    let forget = store.write_shadow::<Zeta, _>(move |tx| Ok(tx.execute(&forget, ())?));
    fixture.runtime.block_on(forget).expect("deleted");
    assert!(delete().expect("deleted"));
    assert!(!blob(named).exists());
    fixture.close(store);
}

#[test]
fn no_dump_replay_or_probe_has_the_sample_and_its_tables_are_registered() {
    let fixture = Fixture::new("shadow-left-out");
    let store = fixture.open();
    fixture.begin(&store);
    fixture.keep_message(&store);
    let registry = test_registry();
    let lifecycle = LifecycleRegistry::builder(&registry).build();
    let lifecycle = lifecycle.expect("a lifecycle registry");
    let wait = |future| fixture.runtime.block_on(future);
    let refused = |error: StoreError| matches!(error, StoreError::NotOpLogged { database: SAMPLE });
    assert!(refused(
        wait(store.logical_dump(SAMPLE, &lifecycle)).expect_err("no dump")
    ));
    let replayed = fixture.runtime.block_on(store.replay(SAMPLE, Vec::new()));
    assert!(refused(replayed.expect_err("no replay")));
    let dump = fixture
        .runtime
        .block_on(store.logical_dump(GLOBAL, &lifecycle))
        .expect("dumped");
    assert!(!dump.contains(ZETA_SAMPLES));
    let gaps = fixture.runtime.block_on(store.lifecycle_gaps(&lifecycle));
    assert_eq!(gaps.expect("listed"), []);

    assert!(store.open_databases().expect("open").contains(&SAMPLE));
    let probes = store.probe_writers().expect("probed");
    assert!(probes.iter().all(|probe| probe.database != SAMPLE));
    let records = "SELECT count(*) FROM store_freshness WHERE subject = 'shadow'";
    assert_eq!(fixture.count(&store, GLOBAL, records), 0);
    fixture.close(store);
}

/// A family whose tables are where `TABLES` and `VARIANTS` may not be.
struct Misplaced;

impl OpFamily for Misplaced {
    const ID: FamilyId = FamilyId::TEST_DELTA;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "KeepNothing",
        version: 1,
        database: DatabaseKind::Shadow,
        storage: StorageEffect::DoesNotGrow,
        derived: &[],
    }];
    const TABLES: &'static [Table] = &[];
    const BLOB_REFERENCES: &'static [BlobReference] = &[];

    type Op = std::convert::Infallible;
    type Error = TestFamilyError;

    fn variant(op: &Self::Op) -> u16 {
        match *op {}
    }

    fn encode(op: &Self::Op) -> Result<Vec<u8>, CodecError> {
        match *op {}
    }

    fn decode(variant: u16, version: u16, _payload: &[u8]) -> Result<Self::Op, CodecError> {
        Err(CodecError::UnknownVariant { variant, version })
    }

    fn apply(op: &Self::Op, _tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        match *op {}
    }

    fn golden_samples() -> Vec<Self::Op> {
        Vec::new()
    }
}

#[test]
fn nothing_that_is_replayed_is_registered_for_the_sample() {
    let refused = Registry::builder().family::<Misplaced>().build();
    assert!(matches!(
        refused.err(),
        Some(RegistryError::NotOpLogged {
            database: DatabaseKind::Shadow,
            ..
        })
    ));
    for (source, target) in [
        (DatabaseKind::Shadow, DatabaseKind::Global),
        (DatabaseKind::Global, DatabaseKind::Shadow),
    ] {
        let consumer = Consumer {
            id: "sample-reader",
            source,
            targets: Box::leak(Box::new([target])),
        };
        let refused = Registry::builder().consumer(consumer).build();
        assert!(matches!(
            refused.err(),
            Some(RegistryError::Consumer { .. })
        ));
    }
}
/// The upkeep of the other databases may take long, and holds no sample meanwhile.
#[test]
fn an_upkeep_under_way_does_not_keep_a_sample_that_ends() {
    let fixture = Fixture::new("shadow-upkeep");
    let store = fixture.open();
    fixture.begin(&store);
    let point = PausePoint::BlobsListed;
    store.arm_pause(point).expect("armed");
    std::thread::scope(|scope| {
        let upkeep = scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread().build();
            let maintained = store.maintain(&NoAlerts);
            runtime.expect("runtime").block_on(maintained)
        });
        assert!(store.wait_paused(point, PAUSE).expect("open"));
        // On its own thread: a panic there still lets the upkeep go on.
        let again = scope.spawn(|| {
            fixture.end(&store).expect("ended");
            fixture.begin(&store)
        });
        let begun = again.join();
        store.release_pause(point).expect("released");
        assert_eq!(begun.expect("begun again"), ShadowBegun::Now);
        let report = upkeep.join().expect("joined").expect("maintained");
        assert!(report.failures.is_empty(), "{:?}", report.failures);
    });
    fixture.keep_message(&store);
    assert_eq!(fixture.rows(&store), 1);
    fixture.close(store);
}

/// The end holds until its files are gone, or says which error left them.
#[test]
fn an_end_answers_once_the_files_are_removed() {
    let fixture = Fixture::new("shadow-end-waits");
    let store = fixture.open();
    fixture.begin(&store);
    fixture.keep_message(&store);
    store
        .arm_pause(PausePoint::ShadowKeyDestroyed)
        .expect("armed");
    let end = end(&store);
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let point = PausePoint::ShadowKeyDestroyed;
            let paused = store.wait_paused(point, PAUSE).expect("open");
            let left = fixture_files(&store);
            store.release_pause(point).expect("released");
            (paused, left)
        });
        fixture.runtime.block_on(end).expect("ended");
        let (paused, left) = watcher.join().expect("watched");
        assert!(paused && left > 0, "the key goes before the files");
    });
    assert_eq!(fixture.files(), BTreeSet::new());
    fixture.close(store);
}

fn fixture_files(store: &Store) -> usize {
    files_in(store.data_directory().join("shadow")).len()
}

/// Whoever sends a message of the sample knows by the mark that the mode ended,
/// though another one began since.
#[test]
fn a_mark_is_of_one_mode() {
    let fixture = Fixture::new("shadow-mark");
    let store = fixture.open();
    assert!(store.shadow_mark().is_none());
    fixture.begin(&store);
    let id = fixture.keep_message(&store);
    let mark = store.shadow_mark();
    assert!(mark.is_some() && mark == store.shadow_mark());
    let look = |id| fixture.look(&store, id);
    assert_eq!(look(id).expect("read"), TEXT);

    fixture.end(&store).expect("ended");
    assert!(store.shadow_mark().is_none());
    assert!(is_missing(look(id)));
    fixture.begin(&store);
    fixture.keep_message(&store);
    assert!(store.shadow_mark().is_some() && store.shadow_mark() != mark);
    fixture.close(store);
}
