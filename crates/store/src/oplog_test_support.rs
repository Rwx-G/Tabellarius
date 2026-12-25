//! Helpers of the op log tests (consumers, retention, replay): stores in
//! one scratch directory, the registry of every family with two durable
//! consumers, and batches of the test families.

use std::future::Future;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_crypto::MasterKeys;
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};

use crate::consumers::Consumer;
use crate::intents::IntentRegistry;
use crate::keyring::KeyringFamily;
use crate::lifecycle::LifecycleRegistry;
use crate::ops::{DatabaseKind, OpFamily, Seq};
use crate::registry::{OPLOG_TABLE, Registry};
use crate::retention::read_truncation_floor;
use crate::sequence::{SequenceFamily, SequenceOp};
use crate::test_families::{Alpha, Beta, BetaOp, Gamma, Note, Zeta};
use crate::test_support::{Scratch, master_keys, runtime, system_clock};
use crate::{Batch, Committed, DatabaseName, Store, StoreError};

pub(crate) const AT_UNIX_MS: i64 = 1_796_515_200_000;
pub(crate) const GLOBAL: DatabaseName = DatabaseName::Global;
pub(crate) const QUEUE: DatabaseName = DatabaseName::Queue;

/// A consumer of account databases copying each kept note into `queue.db`
/// and `global.db`.
pub(crate) const NOTE_COPIER: Consumer = Consumer {
    id: "note-copier",
    source: DatabaseKind::Account,
    targets: &[DatabaseKind::Queue, DatabaseKind::Global],
};

/// A consumer of `global.db` writing to `global.db` itself and to
/// `queue.db`.
pub(crate) const GLOBAL_FEEDER: Consumer = Consumer {
    id: "global-feeder",
    source: DatabaseKind::Global,
    targets: &[DatabaseKind::Global, DatabaseKind::Queue],
};

/// The first account of the tests.
pub(crate) fn account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN)
}

/// The second account of the tests.
pub(crate) fn second_account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN.saturating_add(1))
}

/// The database of [`account`].
pub(crate) fn account_database() -> DatabaseName {
    DatabaseName::Account(account())
}

/// Every family the tests know, production and test, without consumers.
pub(crate) fn every_family() -> crate::RegistryBuilder {
    Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<Alpha>()
        .family::<Beta>()
        .family::<Gamma>()
        .family::<Zeta>()
}

/// Every family and both consumers.
pub(crate) fn oplog_registry() -> Arc<Registry> {
    Arc::new(
        every_family()
            .consumer(NOTE_COPIER)
            .consumer(GLOBAL_FEEDER)
            .build()
            .expect("the families and consumers register"),
    )
}

/// The lifecycle registry of `registry`.
pub(crate) fn lifecycle_of(registry: &Registry) -> LifecycleRegistry {
    LifecycleRegistry::builder(registry)
        .build()
        .expect("the lifecycle registry builds")
}

/// A batch made by the system at [`AT_UNIX_MS`].
pub(crate) fn batch() -> Batch {
    Batch::new(
        Actor::new(Principal::System)
            .with_reason("op log test")
            .expect("a short reason"),
        Origin::System,
        AT_UNIX_MS,
    )
}

/// A batch of the one op `op` of family `F`.
pub(crate) fn one<F: OpFamily>(op: F::Op) -> Batch {
    let mut batch = batch();
    batch.push::<F>(op);
    batch
}

/// A raise of a database of kind `kind` above `above`.
pub(crate) fn raise(kind: DatabaseKind, above: u64) -> Batch {
    one::<SequenceFamily>(SequenceOp::raise(kind, above).expect("a kind with an op log"))
}

/// A note of the kind of database `kind`.
pub(crate) fn note(kind: DatabaseKind, text: &str) -> BetaOp {
    let note = Note {
        text: text.to_owned(),
    };
    match kind {
        DatabaseKind::Global => BetaOp::AddNote(note),
        DatabaseKind::Queue => BetaOp::QueueNote(note),
        DatabaseKind::Account => BetaOp::KeepNote(note),
        DatabaseKind::Shadow => panic!("no op applies to the sample"),
    }
}

/// A position, for the tests that name one directly.
pub(crate) fn seq(position: u64) -> Seq {
    Seq(position)
}

/// Stores in directories of one scratch directory, all under one KEK.
pub(crate) struct Fixture {
    scratch: Scratch,
    keys: Arc<MasterKeys>,
    pub(crate) runtime: tokio::runtime::Runtime,
}

impl Fixture {
    pub(crate) fn new(name: &str) -> Self {
        let scratch = Scratch::new(&format!("oplog-{name}"));
        let keys = Arc::new(master_keys(scratch.path(), &[1]));
        Self {
            scratch,
            keys,
            runtime: runtime(),
        }
    }

    /// The data directory `label`.
    pub(crate) fn data(&self, label: &str) -> PathBuf {
        self.scratch.path().join(format!("data-{label}"))
    }

    pub(crate) fn run<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.block_on(future)
    }

    /// Opens the data directory `label` with `registry`, creating it.
    pub(crate) fn open(&self, label: &str, registry: &Arc<Registry>) -> Store {
        self.try_open(label, registry).expect("opened")
    }

    /// Opens the data directory `label` with `registry`, creating it, and
    /// returns what the open gives.
    pub(crate) fn try_open(
        &self,
        label: &str,
        registry: &Arc<Registry>,
    ) -> Result<Store, StoreError> {
        self.open_under(label, registry, &self.keys)
    }

    /// Opens the data directory `label` with `registry` under the KEK
    /// generations `generations`.
    pub(crate) fn open_with_keks(
        &self,
        label: &str,
        registry: &Arc<Registry>,
        generations: &[u32],
    ) -> Store {
        let keys = Arc::new(master_keys(self.scratch.path(), generations));
        self.open_under(label, registry, &keys).expect("opened")
    }

    fn open_under(
        &self,
        label: &str,
        registry: &Arc<Registry>,
        keys: &Arc<MasterKeys>,
    ) -> Result<Store, StoreError> {
        let data = self.data(label);
        if !data.exists() {
            std::fs::create_dir(&data).expect("data directory");
        }
        self.run(Store::open(
            data,
            Arc::clone(keys),
            Arc::clone(registry),
            system_clock(),
        ))
    }

    /// Opens the data directory `label` with `registry`, the intent
    /// handlers of `intents` and `clock`, creating it, and returns what
    /// the open gives.
    pub(crate) fn open_with_intents(
        &self,
        label: &str,
        registry: &Arc<Registry>,
        intents: &Arc<IntentRegistry>,
        clock: Arc<dyn Clock>,
    ) -> Result<Store, StoreError> {
        let data = self.data(label);
        if !data.exists() {
            std::fs::create_dir(&data).expect("data directory");
        }
        self.run(Store::open_with_intents(
            data,
            Arc::clone(&self.keys),
            Arc::clone(registry),
            Arc::clone(intents),
            clock,
        ))
    }

    /// Opens the existing data directory `label` like
    /// [`Fixture::open_with_intents`], without running the startup sweep,
    /// to look at the intents it would run.
    pub(crate) fn open_unswept(
        &self,
        label: &str,
        registry: &Arc<Registry>,
        intents: &Arc<IntentRegistry>,
        clock: Arc<dyn Clock>,
    ) -> Store {
        self.run(Store::open_unswept(
            self.data(label),
            Arc::clone(&self.keys),
            Arc::clone(registry),
            Arc::clone(intents),
            clock,
            Vec::new(),
        ))
        .expect("opened")
    }

    pub(crate) fn close(&self, store: Store) {
        self.run(store.close()).expect("closed");
    }

    pub(crate) fn submit(
        &self,
        store: &Store,
        name: DatabaseName,
        batch: Batch,
    ) -> Result<Committed, StoreError> {
        self.run(store.submit(name, batch))
    }

    /// Creates the keys of [`account`] in `store`'s `global.db`.
    pub(crate) fn create_account(&self, store: &Store) {
        self.create_account_keys(store, account());
    }

    /// Creates the keys of `account` in `store`'s `global.db`.
    pub(crate) fn create_account_keys(&self, store: &Store, account: AccountId) {
        let mut batch = batch();
        batch.push::<KeyringFamily>(store.new_account_keys(account).expect("account keys"));
        self.submit(store, GLOBAL, batch).expect("account created");
    }

    pub(crate) fn count(&self, store: &Store, name: DatabaseName, table: &str) -> i64 {
        let sql = format!("SELECT count(*) FROM {table}");
        self.run(store.read(name, move |connection| {
            connection.query_row(&sql, [], |row| row.get(0))
        }))
        .expect("counted")
    }

    /// The positions of the `oplog` of `name`, in order.
    pub(crate) fn positions(&self, store: &Store, name: DatabaseName) -> Vec<u64> {
        self.run(store.read(name, |connection| {
            connection
                .prepare("SELECT seq FROM oplog ORDER BY seq")?
                .query_map([], |row| row.get::<_, i64>(0))?
                .map(|seq| seq.map(|seq| u64::try_from(seq).expect("a positive position")))
                .collect()
        }))
        .expect("read")
    }

    /// The position below which retention truncated the `oplog` of `name`.
    pub(crate) fn truncation_floor(&self, store: &Store, name: DatabaseName) -> Option<Seq> {
        self.run(store.read(name, read_truncation_floor))
            .expect("read")
    }

    /// The highest `seq` the `oplog` of `name` ever gave.
    pub(crate) fn high_water(&self, store: &Store, name: DatabaseName) -> u64 {
        let sql = format!(
            "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = '{OPLOG_TABLE}'"
        );
        let high_water: i64 = self
            .run(store.read(name, move |connection| {
                connection.query_row(&sql, [], |row| row.get(0))
            }))
            .expect("read");
        u64::try_from(high_water).expect("a positive high-water mark")
    }
}
