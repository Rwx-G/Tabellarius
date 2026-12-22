//! The story 1.12 matrix through the public API, with two op families
//! owned outside `store` (`owners::delta`, `owners::epsilon`): one batch
//! built from both owners, each owner submitting its own, a `prepare`
//! reading what earlier ops of its batch applied, a failure leaving
//! nothing behind, derived rows, and the storage effect of variants and
//! batches. A rebuild by a builder is crate-visible only, so the rebuild
//! rows are checked by the crate's own tests (`src/derived_tests.rs`).

#![forbid(unsafe_code)]

mod common;
mod owners;

use std::fs;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_store::{
    Batch, Committed, DatabaseName, Denial, GoldenProblem, OpFailure, OpFamily, Registry, Seq,
    Step, StorageEffect, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AllocatedId;

use common::Fixture;
use owners::delta::{self, Delta, DeltaOp, FOLDERS, FolderId};
use owners::epsilon::{self, ENTRIES, ENTRY_WORDS, Epsilon, EpsilonOp};

const AT_UNIX_MS: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;

fn actor() -> Actor {
    Actor::new(Principal::System)
        .with_reason("two owners")
        .expect("a short reason")
}

fn batch() -> Batch {
    Batch::new(actor(), Origin::System, AT_UNIX_MS)
}

fn open(fixture: &Fixture) -> Store {
    fixture
        .open_registered(owners::registry())
        .expect("the store opens")
}

fn submit(fixture: &Fixture, store: &Store, batch: Batch) -> Result<Committed, StoreError> {
    fixture.runtime.block_on(store.submit(GLOBAL, batch))
}

fn rows<T: Send + 'static>(
    fixture: &Fixture,
    store: &Store,
    sql: &str,
    map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T> + Send + 'static,
) -> Vec<T> {
    let sql = sql.to_owned();
    fixture
        .runtime
        .block_on(store.read(GLOBAL, move |connection| {
            connection
                .prepare(&sql)?
                .query_map([], |row| map(row))?
                .collect()
        }))
        .expect("read")
}

fn count(fixture: &Fixture, store: &Store, table: &str) -> i64 {
    rows(
        fixture,
        store,
        &format!("SELECT count(*) FROM {table}"),
        |row| row.get(0),
    )[0]
}

/// Every `AUTOINCREMENT` high-water mark: the `oplog`'s next position and
/// each id allocator.
fn high_water_marks(fixture: &Fixture, store: &Store) -> Vec<(String, i64)> {
    rows(
        fixture,
        store,
        "SELECT name, seq FROM sqlite_sequence ORDER BY name",
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

/// The `oplog` as `(seq, family, variant)`, in order.
fn logged(fixture: &Fixture, store: &Store) -> Vec<(u64, u16, u16)> {
    rows(
        fixture,
        store,
        "SELECT seq, family, variant FROM oplog ORDER BY seq",
        |row| {
            Ok((
                row.get::<_, i64>(0)?.unsigned_abs(),
                row.get(1)?,
                row.get(2)?,
            ))
        },
    )
}

fn seqs(committed: &Committed) -> Vec<Seq> {
    (0..committed.len())
        .map(|index| committed.seq(index).expect("a seq"))
        .collect()
}

/// The words table as `(entry, word)`, ordered.
fn entry_words(fixture: &Fixture, store: &Store) -> Vec<(i64, String)> {
    rows(
        fixture,
        store,
        "SELECT entry, word FROM epsilon_entry_words ORDER BY entry, word",
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

/// The words the builder gives from the entries as they stand.
fn words_of_entries(fixture: &Fixture, store: &Store) -> Vec<(i64, String)> {
    let entries = rows(
        fixture,
        store,
        "SELECT id, text FROM epsilon_entries",
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
    );
    let mut words: Vec<(i64, String)> = entries
        .iter()
        .flat_map(|(entry, text)| epsilon::words(text).map(|word| (*entry, word.to_owned())))
        .collect();
    words.sort();
    words
}

#[test]
fn one_batch_from_two_owners_commits_in_one_transaction_in_batch_order() {
    let fixture = Fixture::new("two-owners");
    let store = open(&fixture);
    let mut mixed = batch();
    mixed
        .push::<Delta>(delta::create_folder("inbox"))
        .push::<Epsilon>(epsilon::append_entry("filed in inbox"))
        .push::<Delta>(delta::create_folder("archive"));
    epsilon::derive_words(&mut mixed);
    let committed = submit(&fixture, &store, mixed).expect("committed");

    let positions = seqs(&committed);
    assert_eq!(positions.len(), 3);
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    let delta_code = FamilyId::TEST_DELTA.code();
    let epsilon_code = FamilyId::TEST_EPSILON.code();
    let in_order: Vec<(u64, u16, u16)> = positions
        .iter()
        .zip([(delta_code, 1), (epsilon_code, 1), (delta_code, 1)])
        .map(|(seq, (family, variant))| (seq.get(), family, variant))
        .collect();
    assert_eq!(logged(&fixture, &store), in_order);
    assert_eq!(
        (
            delta::created_folder(&committed, 0).map(|id| id.sql()),
            delta::created_folder(&committed, 2).map(|id| id.sql()),
        ),
        (Some(1), Some(2))
    );
    assert!(epsilon::appended_entry(&committed, 1).is_some());
    assert_eq!(count(&fixture, &store, FOLDERS), 2);
    assert_eq!(count(&fixture, &store, ENTRIES), 1);
    fixture.close(store);
}

#[test]
fn each_owner_submits_its_own_batch_through_the_same_writer() {
    let fixture = Fixture::new("self-submit");
    let store = open(&fixture);
    let folder = fixture
        .runtime
        .block_on(delta::submit_create_folder(
            &store,
            actor(),
            AT_UNIX_MS,
            "own batch",
        ))
        .expect("delta committed");
    let entry = fixture
        .runtime
        .block_on(epsilon::submit_entry(
            &store,
            actor(),
            AT_UNIX_MS,
            "its own words",
        ))
        .expect("epsilon committed");
    let mut shared = batch();
    shared.push::<Delta>(delta::create_folder("shared"));
    let after = submit(&fixture, &store, shared).expect("committed");

    // One oplog, one sequence of positions across the three batches.
    let positions = [&folder, &entry, &after].map(|committed| committed.seq(0).expect("seq"));
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        logged(&fixture, &store),
        vec![
            (positions[0].get(), FamilyId::TEST_DELTA.code(), 1),
            (positions[1].get(), FamilyId::TEST_EPSILON.code(), 1),
            (positions[2].get(), FamilyId::TEST_DELTA.code(), 1),
        ]
    );
    assert_eq!(
        entry_words(&fixture, &store),
        words_of_entries(&fixture, &store)
    );
    fixture.close(store);
}

#[test]
fn a_prepare_sees_what_earlier_ops_of_its_batch_applied() {
    let fixture = Fixture::new("prepare-sees");
    let store = open(&fixture);
    fixture
        .runtime
        .block_on(epsilon::submit_entry(
            &store,
            actor(),
            AT_UNIX_MS,
            "already there",
        ))
        .expect("committed");

    let mut chained = batch();
    chained
        .push::<Epsilon>(epsilon::append_entry("second"))
        .push::<Delta>(delta::create_folder("between"))
        .push::<Epsilon>(epsilon::append_entry("third"))
        // Finds the entry op 2 applied, not one committed before.
        .push::<Epsilon>(epsilon::remove_last_entry());
    epsilon::derive_words(&mut chained);
    let committed = submit(&fixture, &store, chained).expect("committed");

    let second = epsilon::appended_entry(&committed, 0).expect("appended");
    let third = epsilon::appended_entry(&committed, 2).expect("appended");
    assert_eq!((second.1, third.1), (2, 3), "positions after op 0 applied");
    assert_eq!(
        committed.op::<Epsilon>(3),
        Some(&EpsilonOp::RemoveLastEntry(epsilon::RemoveLastEntry {
            id: Some(third.0)
        }))
    );
    let kept = rows(
        &fixture,
        &store,
        "SELECT position, text FROM epsilon_entries ORDER BY position",
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
    );
    assert_eq!(
        kept,
        vec![(1, "already there".to_owned()), (2, "second".to_owned())]
    );
    // The removed entry's words went with it, in the same batch.
    assert_eq!(
        entry_words(&fixture, &store),
        words_of_entries(&fixture, &store)
    );
    fixture.close(store);
}

/// Submits `doomed`, expects it to fail as `expected` accepts, and checks
/// the store is as it was: rows, `oplog`, next position, id allocators.
/// Failures of an op or of derived rows are counted.
fn fails_leaving_nothing(
    fixture: &Fixture,
    store: &Store,
    doomed: Batch,
    expected: impl Fn(&StoreError) -> bool,
) {
    let tables = [FOLDERS, ENTRIES, ENTRY_WORDS, "oplog"];
    let before: Vec<i64> = tables
        .iter()
        .map(|table| count(fixture, store, table))
        .collect();
    let marks = high_water_marks(fixture, store);
    let failures = store.op_failures(GLOBAL).expect("count");
    let error = submit(fixture, store, doomed)
        .err()
        .expect("the batch failed");
    assert!(expected(&error), "{error}");
    let after: Vec<i64> = tables
        .iter()
        .map(|table| count(fixture, store, table))
        .collect();
    assert_eq!(after, before, "rows of {tables:?}");
    assert_eq!(
        high_water_marks(fixture, store),
        marks,
        "seq or an id moved"
    );
    let counted = matches!(
        error,
        StoreError::OpFailed { .. } | StoreError::DerivedFailed { .. }
    );
    assert_eq!(
        store.op_failures(GLOBAL).expect("count"),
        failures + u64::from(counted)
    );
}

#[test]
fn any_failure_in_a_batch_leaves_no_row_no_log_entry_and_no_moved_counter() {
    let fixture = Fixture::new("third-of-four");
    let store = open(&fixture);
    let folder = fixture
        .runtime
        .block_on(delta::submit_create_folder(
            &store,
            actor(),
            AT_UNIX_MS,
            "existing",
        ))
        .expect("committed");
    let existing = delta::created_folder(&folder, 0).expect("created");

    // The third of four ops fails in its apply: a rename of a folder that
    // does not exist.
    let missing = FolderId::from_allocated(NonZeroU64::new(999).expect("non-zero"));
    let mut doomed = batch();
    doomed
        .push::<Delta>(delta::create_folder("lost"))
        .push::<Epsilon>(epsilon::append_entry("lost words"))
        .push::<Delta>(delta::rename_folder(missing, "nowhere"))
        .push::<Epsilon>(epsilon::append_entry("never reached"));
    epsilon::derive_words(&mut doomed);
    fails_leaving_nothing(&fixture, &store, doomed, |error| {
        matches!(error, StoreError::OpFailed { index: 2, family, source: OpFailure::Apply(source), .. }
            if *family == FamilyId::TEST_DELTA && source.to_string().contains("does not exist"))
    });

    // An op changing a derived table without its rows, and rows carried
    // twice: refused before anything runs, so the table cannot fall out
    // of step with the entries.
    let mut without_words = batch();
    without_words
        .push::<Delta>(delta::rename_folder(existing, "renamed"))
        .push::<Epsilon>(epsilon::remove_last_entry());
    fails_leaving_nothing(&fixture, &store, without_words, |error| {
        matches!(error, StoreError::DerivedRowsMissing { family, variant: "RemoveLastEntry", table: ENTRY_WORDS, database: GLOBAL }
            if *family == FamilyId::TEST_EPSILON)
    });
    let mut words_twice = batch();
    words_twice.push::<Epsilon>(epsilon::append_entry("twice"));
    epsilon::derive_words(epsilon::derive_words(&mut words_twice));
    fails_leaving_nothing(&fixture, &store, words_twice, |error| {
        matches!(error, StoreError::DerivedRowsTwice { family, table: ENTRY_WORDS, database: GLOBAL }
            if *family == FamilyId::TEST_EPSILON)
    });

    // A failed prepare: no entry to remove.
    let mut no_entry = batch();
    no_entry
        .push::<Delta>(delta::rename_folder(existing, "renamed"))
        .push::<Epsilon>(epsilon::remove_last_entry());
    epsilon::derive_words(&mut no_entry);
    fails_leaving_nothing(&fixture, &store, no_entry, |error| {
        matches!(
            error,
            StoreError::OpFailed {
                index: 1,
                source: OpFailure::Prepare(_),
                ..
            }
        )
    });

    // A refused write: derived rows reaching an op-logged table.
    let mut refused = batch();
    refused.push::<Epsilon>(epsilon::append_entry("refused rows"));
    refused.derive::<Epsilon>(ENTRY_WORDS, |_, tx| {
        tx.execute("DELETE FROM epsilon_entries", [])?;
        Ok(())
    });
    fails_leaving_nothing(&fixture, &store, refused, |error| {
        matches!(error, StoreError::DerivedFailed { family, source: OpFailure::Refused { step: Step::DeriveRows, denial: Denial::ForeignTable { table } }, .. }
            if *family == FamilyId::TEST_EPSILON && table == ENTRIES)
    });

    // The same ops without the failing one commit, with the ids and
    // positions the failed batches did not take.
    let mut kept = batch();
    kept.push::<Delta>(delta::create_folder("kept"))
        .push::<Epsilon>(epsilon::append_entry("kept words"));
    epsilon::derive_words(&mut kept);
    let committed = submit(&fixture, &store, kept).expect("committed");
    assert_eq!(
        delta::created_folder(&committed, 0).map(|id| id.sql()),
        Some(2)
    );
    assert_eq!(
        epsilon::appended_entry(&committed, 1).map(|(id, position)| (id.sql(), position)),
        Some((1, 1))
    );
    assert_eq!(
        committed.seq(0).expect("seq").get(),
        folder.seq(0).expect("seq").get() + 1
    );
    assert!(store.writers_alive().expect("alive"));
    fixture.close(store);
}

#[test]
fn derived_rows_commit_with_their_batch_and_never_enter_the_oplog() {
    let fixture = Fixture::new("derived-rows");
    let store = open(&fixture);
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    let mut with_words = batch();
    with_words
        .push::<Epsilon>(epsilon::append_entry("the quick fox"))
        .push::<Delta>(delta::create_folder("animals"))
        .push::<Epsilon>(epsilon::append_entry("jumps"));
    epsilon::derive_words(&mut with_words);
    let committed = submit(&fixture, &store, with_words).expect("committed");

    let first = epsilon::appended_entry(&committed, 0).expect("appended").0;
    let second = epsilon::appended_entry(&committed, 2).expect("appended").0;
    let mut expected: Vec<(i64, String)> = ["the", "quick", "fox"]
        .iter()
        .map(|word| (first.sql(), (*word).to_owned()))
        .chain([(second.sql(), "jumps".to_owned())])
        .collect();
    expected.sort();
    assert_eq!(entry_words(&fixture, &store), expected);
    assert_eq!(words_of_entries(&fixture, &store), expected);
    // Three ops logged, each decoding to its op; nothing for the rows.
    let payloads = rows(
        &fixture,
        &store,
        "SELECT family, variant, version, payload FROM oplog ORDER BY seq",
        |row| {
            Ok((
                row.get::<_, u16>(0)?,
                row.get::<_, u16>(1)?,
                row.get::<_, u16>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        },
    );
    assert_eq!(payloads.len(), 3);
    for (index, (family, variant, version, payload)) in payloads.iter().enumerate() {
        if *family == FamilyId::TEST_EPSILON.code() {
            let decoded = Epsilon::decode(*variant, *version, payload).expect("an entry op");
            assert_eq!(Some(&decoded), committed.op::<Epsilon>(index));
        } else {
            let decoded = Delta::decode(*variant, *version, payload).expect("a folder op");
            assert_eq!(Some(&decoded), committed.op::<Delta>(index));
        }
    }
    let builders = rows(
        &fixture,
        &store,
        "SELECT derived_table, builder, builder_version FROM store_derived_builders",
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, u32>(2)?,
            ))
        },
    );
    assert_eq!(
        builders,
        vec![(
            ENTRY_WORDS.to_owned(),
            epsilon::WORDS_BUILDER.to_owned(),
            Epsilon::DERIVED[0].builder_version
        )]
    );
    fixture.close(store);
}

#[test]
fn derived_rows_for_a_table_their_family_does_not_register_are_refused() {
    let fixture = Fixture::new("derived-misuse");
    let store = open(&fixture);
    let marks = high_water_marks(&fixture, &store);
    // Epsilon's op-logged table, and Epsilon's derived table claimed by
    // Delta.
    let mut op_logged = batch();
    op_logged.push::<Epsilon>(epsilon::append_entry("lost"));
    op_logged.derive::<Epsilon>(ENTRIES, |_, _| Ok(()));
    let mut claimed = batch();
    claimed
        .push::<Epsilon>(epsilon::append_entry("lost"))
        .push::<Delta>(delta::create_folder("lost"));
    claimed.derive::<Delta>(ENTRY_WORDS, |_, _| Ok(()));
    for (refused, family, table) in [
        (op_logged, FamilyId::TEST_EPSILON, ENTRIES),
        (claimed, FamilyId::TEST_DELTA, ENTRY_WORDS),
    ] {
        let error = submit(&fixture, &store, refused).err().expect("refused");
        assert!(
            matches!(&error, StoreError::DerivedTableNotRegistered { family: refused_family, table: refused_table, database: GLOBAL }
                if *refused_family == family && refused_table == table),
            "{error}"
        );
        assert!(error.to_string().contains(table), "{error}");
    }
    // Rows of a family with no op in the batch.
    let mut without_entries = batch();
    without_entries.push::<Delta>(delta::create_folder("lost"));
    epsilon::derive_words(&mut without_entries);
    assert!(matches!(
        submit(&fixture, &store, without_entries),
        Err(StoreError::DerivedFamilyNotInBatch { family, .. }) if family == FamilyId::TEST_EPSILON
    ));
    for table in [FOLDERS, ENTRIES, ENTRY_WORDS, "oplog"] {
        assert_eq!(count(&fixture, &store, table), 0, "{table}");
    }
    assert_eq!(high_water_marks(&fixture, &store), marks);
    fixture.close(store);
}

fn owner_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/owner-ops")
}

fn listed(problems: &[GoldenProblem]) -> String {
    problems
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_owners_match_their_committed_ids_effects_and_fixtures() {
    let registry = owners::registry();
    let committed =
        fs::read_to_string(owner_fixtures().join("registered-ids.txt")).expect("committed ids");
    let ids = registry.check_id_list(&committed);
    assert!(ids.is_empty(), "{}", listed(&ids));
    let directory = owner_fixtures();
    let fixtures = registry.check_fixtures(|path| fs::read_to_string(directory.join(path)).ok());
    assert!(fixtures.is_empty(), "{}", listed(&fixtures));
    assert_eq!(registry.id_list(), committed_lines(&committed));
}

/// The id lines of a committed list, without its comments.
fn committed_lines(committed: &str) -> String {
    committed
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| format!("{line}\n"))
        .collect()
}

#[test]
fn every_variant_and_batch_exposes_its_storage_effect_and_a_changed_effect_fails_naming_it() {
    let fixture = Fixture::new("storage-effect");
    let store = open(&fixture);
    let registry = owners::registry();
    for variant in Delta::VARIANTS {
        assert_eq!(
            registry.storage_effect::<Delta>(variant.number),
            Some(variant.storage)
        );
    }
    for variant in Epsilon::VARIANTS {
        assert_eq!(
            registry.storage_effect::<Epsilon>(variant.number),
            Some(variant.storage)
        );
    }

    let existing = delta::created_folder(
        &fixture
            .runtime
            .block_on(delta::submit_create_folder(
                &store,
                actor(),
                AT_UNIX_MS,
                "kept",
            ))
            .expect("committed"),
        0,
    )
    .expect("created");
    let mut shrinking = batch();
    shrinking.push::<Epsilon>(epsilon::remove_last_entry());
    assert_eq!(
        store
            .storage_effect(GLOBAL, &shrinking)
            .expect("registered"),
        StorageEffect::DoesNotGrow
    );
    // A rename may make its row longer.
    shrinking.push::<Delta>(delta::rename_folder(existing, "renamed"));
    assert_eq!(
        store
            .storage_effect(GLOBAL, &shrinking)
            .expect("registered"),
        StorageEffect::Grows
    );
    assert_eq!(
        registry
            .batch_storage_effect(GLOBAL, &shrinking)
            .expect("registered"),
        StorageEffect::Grows
    );

    // A registry whose effect differs from the committed list fails,
    // naming the variant.
    let committed =
        fs::read_to_string(owner_fixtures().join("registered-ids.txt")).expect("committed ids");
    let edited: String = committed
        .lines()
        .map(|line| {
            if line.split_whitespace().nth(3) == Some("RemoveLastEntry") {
                line.replace("does-not-grow", "grows")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let problems = registry.check_id_list(&edited);
    assert_eq!(
        problems,
        vec![GoldenProblem::StorageEffectChanged {
            family: FamilyId::TEST_EPSILON,
            name: "RemoveLastEntry",
            committed: StorageEffect::Grows,
            registered: StorageEffect::DoesNotGrow,
        }],
        "{}",
        listed(&problems)
    );
    assert!(problems[0].to_string().contains("RemoveLastEntry"));
    fixture.close(store);
}

#[test]
fn a_registry_without_an_owner_refuses_its_ops() {
    let fixture = Fixture::new("one-owner");
    let only_delta = Arc::new(
        Registry::builder()
            .family::<Delta>()
            .build()
            .expect("registry"),
    );
    let store = fixture.open_registered(only_delta).expect("opened");
    let mut mixed = batch();
    mixed
        .push::<Delta>(delta::create_folder("lost"))
        .push::<Epsilon>(epsilon::append_entry("lost"));
    assert!(matches!(
        store.storage_effect(GLOBAL, &mixed),
        Err(StoreError::OpNotRegistered { family, variant: 1 }) if family == FamilyId::TEST_EPSILON
    ));
    assert!(matches!(
        submit(&fixture, &store, mixed),
        Err(StoreError::OpNotRegistered { family, .. }) if family == FamilyId::TEST_EPSILON
    ));
    assert_eq!(count(&fixture, &store, FOLDERS), 0);
    let committed = fixture
        .runtime
        .block_on(delta::submit_create_folder(
            &store,
            actor(),
            AT_UNIX_MS,
            "alone",
        ))
        .expect("committed");
    assert!(matches!(
        committed.op::<Delta>(0),
        Some(DeltaOp::CreateFolder(_))
    ));
    fixture.close(store);
}
