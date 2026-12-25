//! Sequence raises, replay and logical dumps (matrix rows Replay,
//! Property, Corpus and Gap), with the production and test families.

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::env::VarError;
use std::hash::BuildHasher;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass};
use tabellarius_types::limits::ACTOR_TEXT_MAX_BYTES;

use crate::envelope::Envelope;
use crate::keyring::{DestroyShadowDek, KeyringFamily, KeyringOp, RetireAccountDek};
use crate::lifecycle::{LifecycleRegistry, TableLifecycle};
use crate::oplog_test_support::{
    AT_UNIX_MS, Fixture, GLOBAL, GLOBAL_FEEDER, QUEUE, account, account_database, batch,
    every_family, lifecycle_of, note, one, oplog_registry, raise, seq,
};
use crate::ops::{DatabaseKind, OpFamily};
use crate::registry::{Registry, from_hex, to_hex};
use crate::sequence::{SEQ_RAISE_MAX, SequenceFamily, SequenceOp};
use crate::test_families::{
    Alpha, AlphaOp, Beta, CreateWidget, DeleteWidget, Gamma, GammaOp, PruneDeliveries,
    RecordDelivery, RecordRefusal, RecordToken, RehashToken, RejectWidget, RunStatement,
    TestFamilyError, WidgetId, Zeta, ZetaOp,
};
use crate::test_support::{Deriving, LENGTHS, NOTE_LENGTHS, NOTES};
use crate::tree::SERVER_KEYS;
use crate::tx::DerivedTx;
use crate::writer::OpFailure;
use crate::{Batch, Committed, DatabaseName, Store, StoreError};

/// The database of kind `kind` the tests replay: the account database is
/// the first account's.
fn database_of(kind: DatabaseKind) -> DatabaseName {
    match kind {
        DatabaseKind::Global => GLOBAL,
        DatabaseKind::Queue => QUEUE,
        DatabaseKind::Account => account_database(),
        DatabaseKind::Shadow => DatabaseName::Shadow,
    }
}

/// The raise of a database that has an op log.
fn raised(kind: DatabaseKind, above: u64) -> SequenceOp {
    SequenceOp::raise(kind, above).expect("a kind with an op log")
}

/// Replays the `oplog` of `name` in `from` onto the same database of `onto`.
fn replay_into(fixture: &Fixture, from: &Store, onto: &Store, name: DatabaseName) {
    let recorded = fixture.run(from.recorded_oplog(name)).expect("recorded");
    fixture.run(onto.replay(name, recorded)).expect("replayed");
}

/// Fails unless `left` and `right` hold the same op-logged rows, `oplog`
/// and `seq` high-water mark in `name`.
fn assert_equal(
    fixture: &Fixture,
    lifecycle: &LifecycleRegistry,
    left: &Store,
    right: &Store,
    name: DatabaseName,
) {
    let dump = |store: &Store| {
        fixture
            .run(store.logical_dump(name, lifecycle))
            .expect("dumped")
    };
    assert_eq!(dump(left), dump(right), "dumps of {name}");
    assert_eq!(
        fixture.run(left.recorded_oplog(name)).expect("recorded"),
        fixture.run(right.recorded_oplog(name)).expect("recorded"),
        "oplogs of {name}"
    );
    assert_eq!(
        fixture.high_water(left, name),
        fixture.high_water(right, name),
        "high-water marks of {name}"
    );
}

#[test]
fn a_raise_puts_the_next_entry_above_it_and_never_lowers_the_sequence() {
    let fixture = Fixture::new("raise");
    let store = fixture.open("store", &oplog_registry());
    let note_batch = || one::<Beta>(note(DatabaseKind::Global, "a note"));
    fixture.submit(&store, GLOBAL, note_batch()).expect("note");
    fixture
        .submit(&store, GLOBAL, raise(DatabaseKind::Global, 1000))
        .expect("raised");
    assert_eq!(fixture.high_water(&store, GLOBAL), 1000);
    fixture.submit(&store, GLOBAL, note_batch()).expect("note");
    fixture
        .submit(&store, GLOBAL, raise(DatabaseKind::Global, 10))
        .expect("raise below");
    fixture.submit(&store, GLOBAL, note_batch()).expect("note");
    assert_eq!(
        fixture.positions(&store, GLOBAL),
        vec![1, 2, 1001, 1002, 1003]
    );

    let mut within = batch();
    within
        .push::<SequenceFamily>(raised(DatabaseKind::Global, 5000))
        .push::<Beta>(note(DatabaseKind::Global, "after the raise"));
    let committed = fixture.submit(&store, GLOBAL, within).expect("raised");
    assert_eq!(committed.seq(0).map(|seq| seq.get()), Some(1004));
    assert_eq!(committed.seq(1).map(|seq| seq.get()), Some(5001));

    let past = fixture.submit(
        &store,
        GLOBAL,
        raise(DatabaseKind::Global, SEQ_RAISE_MAX + 1),
    );
    assert!(
        matches!(
            past,
            Err(StoreError::OpFailed {
                source: OpFailure::Apply(_),
                ..
            })
        ),
        "{:?}",
        past.err()
    );
    let wrong_kind = fixture.submit(&store, QUEUE, raise(DatabaseKind::Global, 7));
    assert!(matches!(wrong_kind, Err(StoreError::WrongDatabase { .. })));
    assert_eq!(fixture.high_water(&store, GLOBAL), 5001);

    fixture
        .submit(&store, QUEUE, raise(DatabaseKind::Queue, 40))
        .expect("raised");
    fixture.create_account(&store);
    fixture
        .submit(&store, account_database(), raise(DatabaseKind::Account, 70))
        .expect("raised");
    assert_eq!(fixture.high_water(&store, QUEUE), 40);
    assert_eq!(fixture.high_water(&store, account_database()), 70);

    fixture
        .submit(&store, QUEUE, raise(DatabaseKind::Queue, SEQ_RAISE_MAX))
        .expect("raised to the cap");
    let at_the_cap = fixture
        .submit(
            &store,
            QUEUE,
            one::<Beta>(note(DatabaseKind::Queue, "above the cap")),
        )
        .expect("an entry above the cap");
    assert_eq!(
        at_the_cap.seq(0).map(|seq| seq.get()),
        Some(SEQ_RAISE_MAX + 1)
    );
    fixture.close(store);
}

/// The ops of every test family in `global.db`, a raise among them, and
/// the first account's keys, in batches.
fn global_ops(store: &Store) -> Vec<Batch> {
    let widget = WidgetId::from_allocated(NonZeroU64::MIN);
    let mut keys = batch();
    keys.push::<KeyringFamily>(store.new_account_keys(account()).expect("keys"));
    let mut widgets = batch();
    widgets
        .push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
            id: None,
            label: "first".to_owned(),
        }))
        .push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
            id: None,
            label: "second".to_owned(),
        }));
    vec![
        keys,
        widgets,
        one::<Beta>(note(DatabaseKind::Global, "a global note")),
        raise(DatabaseKind::Global, 300),
        one::<Alpha>(AlphaOp::DeleteWidget(DeleteWidget { id: widget })),
        one::<Gamma>(GammaOp::RecordToken(RecordToken {
            hash: vec![1; 4],
            generation: 1,
            expires_at: AT_UNIX_MS,
        })),
        one::<Gamma>(GammaOp::RehashToken(RehashToken {
            old_hash: vec![1; 4],
            hash: vec![2; 4],
            generation: 2,
        })),
        one::<Zeta>(ZetaOp::RecordDelivery(RecordDelivery {
            recipient: "user01@example.com".to_owned(),
            at_unix_ms: AT_UNIX_MS,
        })),
    ]
}

#[test]
fn replay_rebuilds_an_equal_store_and_sets_its_watermarks_to_the_end() {
    let fixture = Fixture::new("replay");
    let registry = oplog_registry();
    let lifecycle = lifecycle_of(&registry);
    let original = fixture.open("original", &registry);
    for batch in global_ops(&original) {
        fixture.submit(&original, GLOBAL, batch).expect("committed");
    }
    fixture
        .submit(
            &original,
            QUEUE,
            one::<Beta>(note(DatabaseKind::Queue, "queued")),
        )
        .expect("committed");
    fixture
        .submit(
            &original,
            account_database(),
            one::<Beta>(note(DatabaseKind::Account, "kept")),
        )
        .expect("committed");
    let mut consumed = batch();
    consumed.advance_watermark(GLOBAL_FEEDER.id, GLOBAL, seq(2));
    fixture
        .submit(&original, GLOBAL, consumed)
        .expect("watermark");

    let replayed = fixture.open("replayed", &registry);
    let server_keys = fixture.data("replayed").join(SERVER_KEYS);
    let keys_before = std::fs::read(&server_keys).expect("server.keys");
    for kind in DatabaseKind::OP_LOGGED {
        let name = database_of(kind);
        replay_into(&fixture, &original, &replayed, name);
        assert_equal(&fixture, &lifecycle, &original, &replayed, name);
    }
    let end = fixture
        .positions(&original, GLOBAL)
        .last()
        .copied()
        .map(seq);
    assert_eq!(
        fixture
            .run(replayed.watermark(GLOBAL_FEEDER.id, GLOBAL, GLOBAL))
            .ok(),
        Some(end),
        "the watermark the database holds for its own log is at the end"
    );
    assert_eq!(
        fixture
            .run(replayed.watermark(GLOBAL_FEEDER.id, GLOBAL, QUEUE))
            .ok(),
        Some(None),
        "a watermark for another database's log is not derived from this one"
    );
    assert_eq!(
        std::fs::read(&server_keys).expect("server.keys"),
        keys_before,
        "replay leaves server.keys byte-identical"
    );

    let next = |store: &Store| {
        fixture
            .submit(
                store,
                GLOBAL,
                one::<Beta>(note(DatabaseKind::Global, "next")),
            )
            .expect("committed")
            .seq(0)
    };
    assert_eq!(next(&original), next(&replayed));
    fixture.close(original);
    fixture.close(replayed);
    assert_eq!(
        std::fs::read(&server_keys).expect("server.keys"),
        keys_before,
        "and closing after it too"
    );
}

#[test]
fn replay_refuses_unknown_ops_disorder_and_a_database_that_is_not_empty() {
    let fixture = Fixture::new("replay-refusals");
    let registry = oplog_registry();
    let original = fixture.open("original", &registry);
    for batch in global_ops(&original) {
        fixture.submit(&original, GLOBAL, batch).expect("committed");
    }
    let recorded = fixture
        .run(original.recorded_oplog(GLOBAL))
        .expect("recorded");

    let without_gamma = Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<Alpha>()
            .family::<Beta>()
            .family::<Zeta>()
            .build()
            .expect("registry"),
    );
    let older = fixture.open("older", &without_gamma);
    let unknown = fixture.run(older.replay(GLOBAL, recorded.clone()));
    assert!(
        matches!(
            unknown,
            Err(StoreError::UnknownOp { family, .. }) if family == FamilyId::TEST_GAMMA.code()
        ),
        "{unknown:?}"
    );
    assert_eq!(
        fixture.positions(&older, GLOBAL),
        Vec::<u64>::new(),
        "nothing is written before every entry is checked"
    );
    fixture.close(older);

    let target = fixture.open("target", &registry);
    let mut reversed = recorded.clone();
    reversed.swap(0, 1);
    assert!(matches!(
        fixture.run(target.replay(GLOBAL, reversed)),
        Err(StoreError::ReplayOutOfOrder { .. })
    ));
    let mut garbage = recorded.clone();
    garbage.push(vec![0xff; 3]);
    assert!(matches!(
        fixture.run(target.replay(GLOBAL, garbage)),
        Err(StoreError::ReplayMalformed { index, .. }) if index == recorded.len()
    ));
    assert!(matches!(
        fixture.run(target.replay(QUEUE, recorded.clone())),
        Err(StoreError::ReplayMalformed { index: 0, .. })
    ));
    fixture
        .submit(
            &target,
            GLOBAL,
            one::<Beta>(note(DatabaseKind::Global, "already")),
        )
        .expect("committed");
    assert!(matches!(
        fixture.run(target.replay(GLOBAL, recorded)),
        Err(StoreError::ReplayTargetNotEmpty { .. })
    ));
    assert_eq!(fixture.positions(&target, GLOBAL), vec![1]);
    assert_eq!(
        fixture
            .run(target.replay(QUEUE, Vec::new()))
            .expect("an empty log replays"),
        None
    );
    fixture.close(target);
    fixture.close(original);
}

/// The lifecycle registry of `Deriving<LENGTHS>`, which registers no
/// lifecycle of its own.
fn deriving_lifecycle(registry: &Registry) -> LifecycleRegistry {
    let table = |table, class| TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        residue: None,
    };
    LifecycleRegistry::builder(registry)
        .family_table(FamilyId::TEST_BETA, table(NOTES, LifecycleClass::OpLogged))
        .family_table(
            FamilyId::TEST_BETA,
            table(NOTE_LENGTHS, LifecycleClass::Derived),
        )
        .build()
        .expect("the lifecycle registry builds")
}

fn note_lengths(committed: &Committed, tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    for index in 0..committed.len() {
        if let Some(text) = committed.op::<Deriving<LENGTHS>>(index) {
            tx.execute(
                "INSERT INTO beta_note_lengths (text, length) VALUES (?1, length(?1))",
                [text],
            )?;
        }
    }
    Ok(())
}

#[test]
fn replay_rebuilds_every_derived_table_with_its_builder() {
    let fixture = Fixture::new("replay-derived");
    let registry = Arc::new(
        Registry::builder()
            .family::<SequenceFamily>()
            .family::<Deriving<LENGTHS>>()
            .build()
            .expect("registry"),
    );
    let lifecycle = deriving_lifecycle(&registry);
    let original = fixture.open("original", &registry);
    for text in ["one", "three", "seventeen"] {
        let mut batch = batch();
        batch
            .push::<Deriving<LENGTHS>>(text.to_owned())
            .derive::<Deriving<LENGTHS>>(NOTE_LENGTHS, note_lengths);
        fixture.submit(&original, GLOBAL, batch).expect("committed");
    }
    let replayed = fixture.open("replayed", &registry);
    replay_into(&fixture, &original, &replayed, GLOBAL);
    assert_equal(&fixture, &lifecycle, &original, &replayed, GLOBAL);
    let lengths = |store: &Store| -> Vec<(String, i64)> {
        fixture
            .run(store.read(GLOBAL, |connection| {
                connection
                    .prepare("SELECT text, length FROM beta_note_lengths ORDER BY text")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            }))
            .expect("read")
    };
    assert_eq!(lengths(&replayed), lengths(&original));
    assert_eq!(lengths(&replayed).len(), 3);
    assert_eq!(
        fixture
            .run(replayed.logical_dump(GLOBAL, &lifecycle))
            .map(|dump| dump.contains(NOTE_LENGTHS))
            .ok(),
        Some(false),
        "derived tables stay out of the dump"
    );
    fixture.close(original);
    fixture.close(replayed);
}

/// A small seeded generator (SplitMix64), so the property test needs no
/// dependency.
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// The cases of the property test: each opens two stores, so the count
/// bounds the time the PR tier spends on it.
const PROPERTY_CASES: u64 = 16;
/// Batches per kind of database and case.
const PROPERTY_BATCHES: u64 = 40;
/// The variable naming the seed of a run to reproduce.
const SEED_VARIABLE: &str = "TABELLARIUS_REPLAY_SEED";

/// The seed of a run: [`SEED_VARIABLE`] when it is set, a random one
/// otherwise. A value that is not a seed fails the run rather than
/// silently running another seed than the one asked for.
fn seed() -> u64 {
    match std::env::var(SEED_VARIABLE) {
        Ok(seed) => seed
            .parse()
            .unwrap_or_else(|error| panic!("{SEED_VARIABLE}={seed:?} is not a seed: {error}")),
        Err(VarError::NotPresent) => RandomState::new().hash_one(SEED_VARIABLE),
        Err(error) => panic!("{SEED_VARIABLE} is not a seed: {error}"),
    }
}

/// Prints the seed when the case it guards panics.
struct SeedReport(u64);

impl Drop for SeedReport {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "the replay property failed for seed {seed}; rerun with {SEED_VARIABLE}={seed}",
                seed = self.0
            );
        }
    }
}

/// One random op of a family with a variant in `global.db`, besides the
/// store's own self-submitted keyring ops.
fn random_global_op(generator: &mut Generator, store: &Store, batch: &mut Batch) {
    let small = |generator: &mut Generator| vec![u8::try_from(generator.below(6)).unwrap_or(0); 2];
    let at =
        |generator: &mut Generator| AT_UNIX_MS + i64::try_from(generator.below(1000)).unwrap_or(0);
    match generator.below(12) {
        0 => batch.push::<Beta>(note(
            DatabaseKind::Global,
            &format!("note {}", generator.below(9)),
        )),
        1 => batch.push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
            id: None,
            label: format!("widget {}", generator.below(9)),
        })),
        2 => batch.push::<Alpha>(AlphaOp::DeleteWidget(DeleteWidget {
            id: WidgetId::from_allocated(NonZeroU64::MIN.saturating_add(generator.below(6))),
        })),
        3 => batch.push::<Alpha>(AlphaOp::RunStatement(RunStatement {
            sql: "UPDATE alpha_widgets SET label = label || '+' WHERE id % 2 = 0".to_owned(),
            during_prepare: false,
        })),
        4 => batch.push::<Gamma>(GammaOp::RecordToken(RecordToken {
            hash: small(generator),
            generation: 1,
            expires_at: at(generator),
        })),
        5 => batch.push::<Gamma>(GammaOp::RehashToken(RehashToken {
            old_hash: small(generator),
            hash: small(generator),
            generation: 2,
        })),
        6 => batch.push::<Gamma>(GammaOp::RecordRefusal(RecordRefusal {
            hash: small(generator),
        })),
        7 => batch.push::<Zeta>(ZetaOp::RecordDelivery(RecordDelivery {
            recipient: format!("user{:02}@example.com", generator.below(5)),
            at_unix_ms: at(generator),
        })),
        8 => batch.push::<Zeta>(ZetaOp::PruneDeliveries(PruneDeliveries {
            before_unix_ms: at(generator),
        })),
        9 => {
            let account =
                AccountId::from_allocated(NonZeroU64::MIN.saturating_add(1 + generator.below(3)));
            batch.push::<KeyringFamily>(store.new_account_keys(account).expect("keys"))
        }
        10 => batch.push::<SequenceFamily>(raised(DatabaseKind::Global, generator.below(4000))),
        _ => batch.push::<Alpha>(AlphaOp::RejectWidget(RejectWidget {
            reason: "a failing batch".to_owned(),
        })),
    };
}

/// One random op of a family with a variant in databases of `kind`.
fn random_op(generator: &mut Generator, store: &Store, kind: DatabaseKind, batch: &mut Batch) {
    if kind == DatabaseKind::Global {
        return random_global_op(generator, store, batch);
    }
    if generator.below(5) == 0 {
        batch.push::<SequenceFamily>(raised(kind, generator.below(4000)));
    } else {
        batch.push::<Beta>(note(kind, &format!("note {}", generator.below(9))));
    }
}

/// Submits random batches of one to three ops to the database of `kind`
/// of `store`, and now and then a keyring op the store submits itself; a
/// batch that fails leaves nothing, as it must. `global.db` ends with the
/// first account's keys and a rotation of its DEK, so the account
/// database of a store replaying it opens.
fn submit_random(fixture: &Fixture, generator: &mut Generator, store: &Store, kind: DatabaseKind) {
    let name = database_of(kind);
    let actor = || Actor::new(Principal::System);
    for _ in 0..PROPERTY_BATCHES {
        if kind == DatabaseKind::Global && generator.below(10) == 0 {
            fixture
                .run(store.add_shadow_dek(actor(), Origin::System, AT_UNIX_MS))
                .expect("shadow DEK");
            continue;
        }
        let mut batch = batch();
        for _ in 0..=generator.below(3) {
            random_op(generator, store, kind, &mut batch);
        }
        match fixture.submit(store, name, batch) {
            Ok(_) | Err(StoreError::OpFailed { .. }) => {}
            Err(error) => panic!("an unexpected failure: {error}"),
        }
    }
    if kind == DatabaseKind::Global {
        fixture.create_account(store);
        fixture
            .run(store.rotate_account_dek(account(), actor(), Origin::System, AT_UNIX_MS))
            .expect("rotated");
    }
}

#[test]
fn random_op_sequences_replayed_onto_empty_stores_give_identical_dumps() {
    let base = seed();
    let registry = oplog_registry();
    let lifecycle = lifecycle_of(&registry);
    for case in 0..PROPERTY_CASES {
        let seed = base.wrapping_add(case);
        let _report = SeedReport(seed);
        let mut generator = Generator(seed);
        let fixture = Fixture::new(&format!("property-{case}"));
        let original = fixture.open("original", &registry);
        let replayed = fixture.open("replayed", &registry);
        for kind in DatabaseKind::OP_LOGGED {
            submit_random(&fixture, &mut generator, &original, kind);
            let name = database_of(kind);
            replay_into(&fixture, &original, &replayed, name);
            assert_equal(&fixture, &lifecycle, &original, &replayed, name);
        }
        fixture.close(original);
        fixture.close(replayed);
    }
}

/// The committed corpus: per kind of database, `<kind>.oplog.hex` (one
/// encoded envelope per line) and `<kind>.dump` (the dump replaying it
/// gives).
fn corpus_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/replay")
}

fn corpus_registry() -> Arc<Registry> {
    Arc::new(every_family().build().expect("registry"))
}

/// The committed envelopes of `kind`, none when the file is missing.
fn corpus_envelopes(kind: DatabaseKind) -> Vec<Vec<u8>> {
    std::fs::read_to_string(corpus_directory().join(format!("{kind}.oplog.hex")))
        .unwrap_or_default()
        .lines()
        .map(|line| from_hex(line).expect("a line of lowercase hex"))
        .collect()
}

/// An op kind: family code, variant number, payload version.
type OpKind = (u16, u16, u16);

/// Whether variant `variant` of `family` is one whose `apply` always
/// fails, so that no recorded log can hold it.
fn never_logged(family: FamilyId, variant: &str) -> bool {
    family == FamilyId::TEST_ALPHA && matches!(variant, "RejectWidget" | "CrashWidget")
}

/// The op kinds of `registry` a log of a database of `kind` can hold.
fn op_kinds_of(registry: &Registry, kind: DatabaseKind) -> BTreeSet<OpKind> {
    registry
        .families()
        .flat_map(|family| {
            family
                .variants
                .iter()
                .filter(move |variant| {
                    variant.database == kind && !never_logged(family.id, variant.name)
                })
                .map(move |variant| (family.id.code(), variant.number, variant.version))
        })
        .collect()
}

/// The op kinds the envelopes `recorded` hold.
fn op_kinds_in(recorded: &[Vec<u8>]) -> BTreeSet<OpKind> {
    recorded
        .iter()
        .map(|bytes| {
            let envelope = Envelope::decode(bytes).expect("an envelope");
            (envelope.family, envelope.variant, envelope.version)
        })
        .collect()
}

/// The data directory label of the corpus stores.
const CORPUS_LABEL: &str = "corpus";

fn submit_all(fixture: &Fixture, store: &Store, name: DatabaseName, batches: Vec<Batch>) {
    for batch in batches {
        fixture.submit(store, name, batch).expect("committed");
    }
}

/// Logs ops of `op_kind` in the database of `kind` of `store`, for the
/// corpus, and returns the store, reopened when the op needs another KEK
/// generation. An op kind joining a registry of the corpus adds its arm
/// here, then extends the corpus (`tests/fixtures/replay/README.md`).
fn add_to_corpus(
    fixture: &Fixture,
    store: Store,
    registry: &Arc<Registry>,
    op_kind: OpKind,
    kind: DatabaseKind,
) -> Store {
    let (family, number, _) = op_kind;
    let variant = registry
        .family(family)
        .and_then(|entry| entry.variant(number))
        .map(|variant| variant.name)
        .expect("a registered variant");
    let name = database_of(kind);
    let at = AT_UNIX_MS;
    let actor = || Actor::new(Principal::System);
    match (FamilyId::from_code(family), variant) {
        (Some(FamilyId::KEYRING), "CreateAccountKeys") => {
            let mut keys = batch();
            keys.push::<KeyringFamily>(store.new_account_keys(account()).expect("keys"));
            submit_all(fixture, &store, name, vec![keys]);
        }
        (Some(FamilyId::KEYRING), "AddAccountDek") => {
            fixture
                .run(store.rotate_account_dek(account(), actor(), Origin::System, at))
                .expect("rotated");
        }
        (Some(FamilyId::KEYRING), "AddShadowDek") => {
            fixture
                .run(store.add_shadow_dek(actor(), Origin::System, at))
                .expect("shadow DEK");
        }
        (Some(FamilyId::KEYRING), "DestroyShadowDek") => {
            // Then a key of the next mode, for the dump to have one.
            let mut destroyed = batch();
            destroyed.push::<KeyringFamily>(KeyringOp::DestroyShadowDek(DestroyShadowDek {}));
            submit_all(fixture, &store, name, vec![destroyed]);
            fixture
                .run(store.add_shadow_dek(actor(), Origin::System, at))
                .expect("shadow DEK");
        }
        (Some(FamilyId::KEYRING), "RetireAccountDek") => {
            // The generation the account rotation of the corpus made older,
            // logged directly: the store retires one only once the sweep
            // and the blob walk moved everything off it.
            let mut retired = batch();
            retired.push::<KeyringFamily>(KeyringOp::RetireAccountDek(RetireAccountDek {
                account: account(),
                generation: 1,
            }));
            submit_all(fixture, &store, name, vec![retired]);
        }
        (Some(FamilyId::KEYRING), "RewrapKeys") => {
            fixture.close(store);
            let store = fixture.open_with_keks(CORPUS_LABEL, registry, &[1, 2]);
            let copies = fixture
                .run(store.rewrap_keys(actor(), Origin::System, at))
                .expect("rewrapped");
            assert!(copies > 0, "a KEK rotation adds copies");
            return store;
        }
        (Some(FamilyId::SEQUENCE), _) => submit_all(fixture, &store, name, vec![raise(kind, 100)]),
        (Some(FamilyId::TEST_ALPHA), "CreateWidget") => submit_all(
            fixture,
            &store,
            name,
            ["first", "second"]
                .into_iter()
                .map(|label| {
                    one::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
                        id: None,
                        label: label.to_owned(),
                    }))
                })
                .collect(),
        ),
        (Some(FamilyId::TEST_ALPHA), "DeleteWidget") => submit_all(
            fixture,
            &store,
            name,
            vec![one::<Alpha>(AlphaOp::DeleteWidget(DeleteWidget {
                id: WidgetId::from_allocated(NonZeroU64::MIN),
            }))],
        ),
        (Some(FamilyId::TEST_ALPHA), "RunStatement") => submit_all(
            fixture,
            &store,
            name,
            vec![one::<Alpha>(AlphaOp::RunStatement(RunStatement {
                sql: "UPDATE alpha_widgets SET label = upper(label)".to_owned(),
                during_prepare: false,
            }))],
        ),
        (Some(FamilyId::TEST_BETA), _) => submit_all(
            fixture,
            &store,
            name,
            vec![
                one::<Beta>(note(kind, "corpus note one")),
                one::<Beta>(note(kind, "corpus note two")),
            ],
        ),
        (Some(FamilyId::TEST_GAMMA), "RecordToken") => submit_all(
            fixture,
            &store,
            name,
            vec![one::<Gamma>(GammaOp::RecordToken(RecordToken {
                hash: vec![0x0a; 4],
                generation: 1,
                expires_at: at,
            }))],
        ),
        (Some(FamilyId::TEST_GAMMA), "RehashToken") => submit_all(
            fixture,
            &store,
            name,
            vec![one::<Gamma>(GammaOp::RehashToken(RehashToken {
                old_hash: vec![0x0a; 4],
                hash: vec![0x0b; 4],
                generation: 2,
            }))],
        ),
        (Some(FamilyId::TEST_GAMMA), "RecordRefusal") => submit_all(
            fixture,
            &store,
            name,
            vec![one::<Gamma>(GammaOp::RecordRefusal(RecordRefusal {
                hash: vec![0x0c; 4],
            }))],
        ),
        (Some(FamilyId::TEST_ZETA), "RecordDelivery") => submit_all(
            fixture,
            &store,
            name,
            vec![
                one::<Zeta>(ZetaOp::RecordDelivery(RecordDelivery {
                    recipient: "user01@example.com".to_owned(),
                    at_unix_ms: at - 10,
                })),
                one::<Zeta>(ZetaOp::RecordDelivery(RecordDelivery {
                    recipient: "user02@example.com".to_owned(),
                    at_unix_ms: at,
                })),
            ],
        ),
        (Some(FamilyId::TEST_ZETA), "PruneDeliveries") => submit_all(
            fixture,
            &store,
            name,
            vec![one::<Zeta>(ZetaOp::PruneDeliveries(PruneDeliveries {
                before_unix_ms: at - 5,
            }))],
        ),
        _ => panic!(
            "{variant} of family {family} has no corpus ops for {kind} databases: add them here"
        ),
    }
    store
}

#[test]
fn the_committed_corpus_replays_to_its_expected_dumps() {
    let registry = corpus_registry();
    let lifecycle = lifecycle_of(&registry);
    let fixture = Fixture::new("corpus");
    let store = fixture.open(CORPUS_LABEL, &registry);
    for kind in DatabaseKind::OP_LOGGED {
        let recorded = corpus_envelopes(kind);
        let missing: Vec<OpKind> = op_kinds_of(&registry, kind)
            .difference(&op_kinds_in(&recorded))
            .copied()
            .collect();
        assert!(
            missing.is_empty(),
            "the {kind} corpus holds no op of kinds {missing:?} (family, variant, version): extend it (tests/fixtures/replay/README.md)"
        );
        let name = database_of(kind);
        fixture
            .run(store.replay(name, recorded.clone()))
            .expect("the corpus replays");
        let expected = std::fs::read_to_string(corpus_directory().join(format!("{kind}.dump")))
            .expect("the expected dump");
        assert_eq!(
            fixture
                .run(store.logical_dump(name, &lifecycle))
                .expect("dumped"),
            expected,
            "the {kind} corpus"
        );
        assert_eq!(
            fixture.run(store.recorded_oplog(name)).expect("recorded"),
            recorded,
            "replay writes the {kind} corpus's oplog as recorded"
        );
    }
    fixture.close(store);
}

/// Writes the corpus: for each kind, replays what is committed, appends
/// ops of every op kind not in it yet, and writes the envelopes and the
/// dump back. Envelopes already committed are kept byte for byte.
#[test]
#[ignore = "writes tests/fixtures/replay; run by hand to extend the corpus (see its README)"]
fn extend_the_replay_corpus() {
    let registry = corpus_registry();
    let lifecycle = lifecycle_of(&registry);
    let fixture = Fixture::new("corpus-extend");
    let mut store = fixture.open(CORPUS_LABEL, &registry);
    for kind in DatabaseKind::OP_LOGGED {
        let name = database_of(kind);
        let committed = corpus_envelopes(kind);
        let present = op_kinds_in(&committed);
        fixture
            .run(store.replay(name, committed))
            .expect("the committed corpus replays");
        for op_kind in op_kinds_of(&registry, kind).difference(&present) {
            store = add_to_corpus(&fixture, store, &registry, *op_kind, kind);
        }
        let lines: String = fixture
            .run(store.recorded_oplog(name))
            .expect("recorded")
            .iter()
            .map(|envelope| format!("{}\n", to_hex(envelope)))
            .collect();
        std::fs::write(corpus_directory().join(format!("{kind}.oplog.hex")), lines)
            .expect("envelopes written");
        let dump = fixture
            .run(store.logical_dump(name, &lifecycle))
            .expect("dumped");
        std::fs::write(corpus_directory().join(format!("{kind}.dump")), dump)
            .expect("dump written");
    }
    fixture.close(store);
}

#[test]
fn a_consumer_retention_and_replay_cross_a_raised_gap_without_missing_or_repeating() {
    let fixture = Fixture::new("gap");
    let registry = oplog_registry();
    let lifecycle = lifecycle_of(&registry);
    let original = fixture.open("original", &registry);
    let seed = seed();
    let _report = SeedReport(seed);
    let gap = 10 + Generator(seed).below(1_000_000);
    let global_note = |text: &str| one::<Beta>(note(DatabaseKind::Global, text));
    fixture
        .submit(&original, GLOBAL, global_note("before"))
        .expect("committed");
    fixture
        .submit(&original, GLOBAL, raise(DatabaseKind::Global, gap))
        .expect("raised");
    fixture
        .submit(&original, GLOBAL, global_note("after"))
        .expect("committed");
    let positions = fixture.positions(&original, GLOBAL);
    assert_eq!(positions, vec![1, 2, gap + 1]);

    let replayed = fixture.open("replayed", &registry);
    replay_into(&fixture, &original, &replayed, GLOBAL);
    assert_equal(&fixture, &lifecycle, &original, &replayed, GLOBAL);

    // The feeder copies each global note into queue.db, one entry at a
    // time, so it steps over the gap entry by entry.
    let mut read = Vec::new();
    loop {
        let entries = fixture
            .run(original.consumer_entries(GLOBAL_FEEDER.id, GLOBAL, QUEUE, 1))
            .expect("read");
        let Some(entry) = entries.first() else {
            break;
        };
        read.push(entry.seq.get());
        let mut batch = batch();
        if let Some(Ok(crate::test_families::BetaOp::AddNote(added))) = entry.decode::<Beta>() {
            batch.push::<Beta>(note(DatabaseKind::Queue, &added.text));
        }
        batch.advance_watermark(GLOBAL_FEEDER.id, GLOBAL, entry.seq);
        fixture.submit(&original, QUEUE, batch).expect("consumed");
    }
    assert_eq!(read, positions, "every entry once, across the gap");
    assert_eq!(fixture.count(&original, QUEUE, "beta_queue_notes"), 2);

    let mut at_the_end = batch();
    at_the_end.advance_watermark(GLOBAL_FEEDER.id, GLOBAL, seq(gap + 1));
    fixture
        .submit(&original, GLOBAL, at_the_end)
        .expect("advanced");
    fixture
        .run(original.record_verified_snapshot(GLOBAL, seq(1 + gap / 2)))
        .expect("snapshot inside the gap");
    let retained = fixture
        .run(original.retain_oplog(GLOBAL, &NoAlerts))
        .expect("retention pass");
    assert_eq!(retained.floor, Some(seq(1 + gap / 2)));
    assert_eq!(fixture.positions(&original, GLOBAL), vec![gap + 1]);
    assert_eq!(
        fixture
            .run(original.consumer_entries(GLOBAL_FEEDER.id, GLOBAL, QUEUE, usize::MAX))
            .expect("read"),
        Vec::new(),
        "nothing is read twice after the truncation"
    );
    assert_eq!(
        fixture
            .run(replayed.consumer_entries(GLOBAL_FEEDER.id, GLOBAL, GLOBAL, usize::MAX))
            .expect("read"),
        Vec::new(),
        "a replayed database's own watermark is at the end"
    );
    let next = |store: &Store| {
        fixture
            .submit(store, GLOBAL, global_note("next"))
            .expect("committed")
            .seq(0)
    };
    assert_eq!(next(&original), next(&replayed));
    fixture.close(original);
    fixture.close(replayed);
}

/// `recorded` with `change` made to its envelope, encoded again.
fn altered(recorded: &[u8], change: impl FnOnce(&mut Envelope)) -> Vec<u8> {
    let mut envelope = Envelope::decode(recorded).expect("an envelope");
    change(&mut envelope);
    envelope.encode().expect("encoded")
}

/// An entry at `position` raising a database of kind `kind` above
/// `above`, with the actor, origin and time of `template`.
fn raise_entry(template: &[u8], position: u64, kind: DatabaseKind, above: u64) -> Vec<u8> {
    let op = raised(kind, above);
    let variant = SequenceFamily::variant(&op);
    let version = SequenceFamily::VARIANTS
        .iter()
        .find(|registered| registered.number == variant)
        .map(|registered| registered.version)
        .expect("a registered variant");
    altered(template, |envelope| {
        envelope.seq = position;
        envelope.family = SequenceFamily::ID.code();
        envelope.variant = variant;
        envelope.version = version;
        envelope.payload = SequenceFamily::encode(&op).expect("encoded");
    })
}

/// Logs one global note per text in `store`.
fn global_notes(fixture: &Fixture, store: &Store, texts: &[&str]) {
    for text in texts {
        fixture
            .submit(store, GLOBAL, one::<Beta>(note(DatabaseKind::Global, text)))
            .expect("note");
    }
}

#[test]
fn replay_across_transaction_boundaries_gives_the_same_store() {
    let fixture = Fixture::new("replay-chunks");
    let registry = oplog_registry();
    let lifecycle = lifecycle_of(&registry);
    let original = fixture.open("original", &registry);
    for batch in global_ops(&original) {
        fixture.submit(&original, GLOBAL, batch).expect("committed");
    }
    let recorded = fixture
        .run(original.recorded_oplog(GLOBAL))
        .expect("recorded");
    let per_transaction = 2;
    assert!(
        recorded.len() > 2 * per_transaction,
        "the log spans several transactions"
    );
    let end = fixture
        .positions(&original, GLOBAL)
        .last()
        .copied()
        .map(seq);

    let replayed = fixture.open("replayed", &registry);
    let reached = fixture
        .run(replayed.replay_with(GLOBAL, recorded, per_transaction))
        .expect("replayed");
    assert_eq!(reached, end);
    assert_equal(&fixture, &lifecycle, &original, &replayed, GLOBAL);
    assert_eq!(
        fixture
            .run(replayed.watermark(GLOBAL_FEEDER.id, GLOBAL, GLOBAL))
            .ok(),
        Some(end)
    );
    let next = |store: &Store| {
        fixture
            .submit(
                store,
                GLOBAL,
                one::<Beta>(note(DatabaseKind::Global, "next")),
            )
            .expect("committed")
            .seq(0)
    };
    assert_eq!(next(&original), next(&replayed));
    fixture.close(original);
    fixture.close(replayed);
}

#[test]
fn a_replay_failing_part_way_leaves_a_mark_that_refuses_the_next_open() {
    let fixture = Fixture::new("replay-unfinished");
    let registry = oplog_registry();
    let original = fixture.open("original", &registry);
    global_notes(&fixture, &original, &["one", "two", "three"]);
    let mut recorded = fixture
        .run(original.recorded_oplog(GLOBAL))
        .expect("recorded");
    fixture.close(original);
    let valid = recorded.clone();
    let past_the_cap = raise_entry(&recorded[0], 4, DatabaseKind::Global, SEQ_RAISE_MAX + 1);
    recorded.push(past_the_cap);
    let failed_at_the_raise = |result: &Result<Option<crate::ops::Seq>, StoreError>| {
        matches!(
            result,
            Err(StoreError::ReplayFailed { seq: at, family, source: OpFailure::Apply(_), .. })
                if *at == seq(4) && *family == FamilyId::SEQUENCE
        )
    };

    let whole = fixture.open("whole", &registry);
    let failed = fixture.run(whole.replay(GLOBAL, recorded.clone()));
    assert!(failed_at_the_raise(&failed), "{failed:?}");
    assert_eq!(
        fixture.positions(&whole, GLOBAL),
        Vec::<u64>::new(),
        "nothing of the failed transaction is written"
    );
    fixture.close(whole);
    let whole = fixture.open("whole", &registry);
    assert_eq!(
        fixture.run(whole.replay(GLOBAL, valid)).ok(),
        Some(Some(seq(3))),
        "a transaction rolled back leaves no mark"
    );
    fixture.close(whole);

    let chunked = fixture.open("chunked", &registry);
    let failed = fixture.run(chunked.replay_with(GLOBAL, recorded, 2));
    assert!(failed_at_the_raise(&failed), "{failed:?}");
    assert_eq!(
        fixture.positions(&chunked, GLOBAL),
        vec![1, 2],
        "the first transaction stands, the failed one left nothing"
    );
    assert_eq!(
        fixture
            .run(chunked.watermark(GLOBAL_FEEDER.id, GLOBAL, GLOBAL))
            .ok(),
        Some(None),
        "watermarks are written by the last transaction only"
    );
    fixture.close(chunked);
    let reopened = fixture.try_open("chunked", &registry);
    assert!(
        matches!(&reopened, Err(StoreError::ReplayUnfinished { .. })),
        "{:?}",
        reopened.err()
    );
}

#[test]
fn replay_refuses_positions_out_of_range_an_oversized_actor_and_an_entry_under_a_raise() {
    let fixture = Fixture::new("replay-malformed");
    let registry = oplog_registry();
    let original = fixture.open("original", &registry);
    global_notes(&fixture, &original, &["before"]);
    fixture
        .submit(&original, GLOBAL, raise(DatabaseKind::Global, 100))
        .expect("raised");
    global_notes(&fixture, &original, &["after"]);
    assert_eq!(fixture.positions(&original, GLOBAL), vec![1, 2, 101]);
    let recorded = fixture
        .run(original.recorded_oplog(GLOBAL))
        .expect("recorded");
    fixture.close(original);

    let target = fixture.open("target", &registry);
    let with = |index: usize, change: &dyn Fn(&mut Envelope)| {
        let mut changed = recorded.clone();
        changed[index] = altered(&recorded[index], change);
        fixture.run(target.replay(GLOBAL, changed))
    };
    let past_i64 = u64::try_from(i64::MAX).expect("a positive bound") + 1;
    for (index, position) in [(0, 0), (2, past_i64)] {
        let refused = with(index, &|envelope| envelope.seq = position);
        assert!(
            matches!(&refused, Err(StoreError::ReplayMalformed { index: at, .. }) if *at == index),
            "position {position}: {refused:?}"
        );
    }
    let oversized = with(1, &|envelope| {
        envelope.actor.reason = Some("x".repeat(ACTOR_TEXT_MAX_BYTES + 1));
    });
    assert!(
        matches!(
            &oversized,
            Err(StoreError::ReplayMalformed { index: 1, .. })
        ),
        "{oversized:?}"
    );
    for position in [100, 50] {
        let under = with(2, &|envelope| envelope.seq = position);
        assert!(
            matches!(
                &under,
                Err(StoreError::ReplayOutOfOrder { previous, seq: at, .. })
                    if *previous == seq(100) && *at == seq(position)
            ),
            "position {position}: {under:?}"
        );
    }
    assert_eq!(fixture.positions(&target, GLOBAL), Vec::<u64>::new());
    assert_eq!(
        fixture.run(target.replay(GLOBAL, recorded)).ok(),
        Some(Some(seq(101)))
    );
    fixture.close(target);
}

#[test]
fn replay_refuses_a_target_holding_a_watermark_or_a_snapshot_position() {
    let fixture = Fixture::new("replay-bookkeeping");
    let registry = oplog_registry();
    let original = fixture.open("original", &registry);
    for text in ["one", "two"] {
        fixture
            .submit(
                &original,
                QUEUE,
                one::<Beta>(note(DatabaseKind::Queue, text)),
            )
            .expect("note");
    }
    let recorded = fixture
        .run(original.recorded_oplog(QUEUE))
        .expect("recorded");
    fixture.close(original);

    let watermarked = fixture.open("watermarked", &registry);
    global_notes(&fixture, &watermarked, &["source"]);
    let mut consumed = batch();
    consumed.advance_watermark(GLOBAL_FEEDER.id, GLOBAL, seq(1));
    fixture
        .submit(&watermarked, QUEUE, consumed)
        .expect("watermark only");
    assert_eq!(fixture.positions(&watermarked, QUEUE), Vec::<u64>::new());
    assert!(matches!(
        fixture.run(watermarked.replay(QUEUE, recorded.clone())),
        Err(StoreError::ReplayTargetNotEmpty { .. })
    ));
    fixture.close(watermarked);

    let snapshotted = fixture.open("snapshotted", &registry);
    fixture
        .run(snapshotted.record_verified_snapshot(QUEUE, seq(5)))
        .expect("snapshot recorded");
    assert!(matches!(
        fixture.run(snapshotted.replay(QUEUE, recorded)),
        Err(StoreError::ReplayTargetNotEmpty { .. })
    ));
    assert_eq!(fixture.positions(&snapshotted, QUEUE), Vec::<u64>::new());
    fixture.close(snapshotted);
}
