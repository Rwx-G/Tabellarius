//! The maintenance call (story 1.19): rotation at the threshold and after
//! a crash part way, the bounded sweep, account DEK retirement with its
//! blobs and its guards, the per-step report, a clock run ahead then set
//! back, and a queue or account blob write interleaved with a retirement.

use std::future::Future;
use std::io::Cursor;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tabellarius_crypto::{BLOB_HEADER_LEN, BlobHeader, BlobId, KeyGeneration, KeyKind};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::clock::DAY_MS;
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::{
    INTENT_APPLIED_RETENTION, INTENT_RETENTION, INTENT_RUN_WINDOW, RETIREMENT_RETRY_INTERVAL,
    WALL_CLOCK_JUMP_FOLLOWED, WALL_CLOCK_JUMP_HELD, WALL_CLOCK_STEP_TOLERANCE,
};
use tabellarius_types::{Clock, ManualClock};

use crate::account_tests::{AT_UNIX_MS, Fixture, account, batch};
use crate::blobs::{CollectionSettings, account_blob_relative, account_blob_root};
use crate::consumers::Consumer;
use crate::database::{SEAL_RESERVATION, lock};
use crate::intents::{IntentFailure, IntentId, IntentRegistry, IntentRun};
use crate::keyring::{self, RETIRED_KEYS_TABLE};
use crate::maintenance::{MaintenanceSettings, MaintenanceStep, retirement_waits};
use crate::oplog_test_support::{self, every_family};
use crate::ops::DatabaseKind;
use crate::registry::OPLOG_TABLE;
use crate::rotation::{Rotation, mark_all_retiring};
use crate::server_keys;
use crate::test_families::{
    Beta, BetaOp, FlakyNotes, GammaTokens, GlobalNotes, KeyedLookupCase, Note, NoteFanOut,
    QueueNotes,
};
use crate::test_support::runtime;
use crate::wall_clock::{WallClockAnomaly, WallClockStanding};
use crate::{
    Batch, DatabaseName, IntentStart, MaintenanceReport, NotRetirable, PausePoint,
    RetirementWaiting, Store, StoreError, tree,
};

const GLOBAL: DatabaseName = DatabaseName::Global;
const QUEUE: DatabaseName = DatabaseName::Queue;

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("a generation")
}

/// The default settings, rotating at `rotation_seals`.
fn rotating_at(rotation_seals: u64) -> MaintenanceSettings {
    MaintenanceSettings {
        rotation_seals,
        ..MaintenanceSettings::DEFAULT
    }
}

/// The default settings without rotation.
fn never_rotating() -> MaintenanceSettings {
    rotating_at(u64::MAX)
}

fn maintain(fixture: &Fixture, store: &Store, settings: MaintenanceSettings) -> MaintenanceReport {
    fixture
        .runtime
        .block_on(store.maintain_with(&NoAlerts, settings))
        .expect("the store is open")
}

/// `report` without any failed step.
fn clean(report: MaintenanceReport) -> MaintenanceReport {
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    report
}

/// The report of the first call of `maintain` that closes an account. A call works
/// in it, and leaves it open for the next one when a job is on its way out still.
/// The clock stands, so an account whose use that work counts as never closes.
fn closing(maintain: impl Fn() -> MaintenanceReport) -> MaintenanceReport {
    for _ in 0..100 {
        let report = maintain();
        if !report.accounts_closed.is_empty() {
            return report;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("no account closes");
}

fn add_note(fixture: &Fixture, store: &Store, text: &str) {
    let mut note = batch();
    note.push::<Beta>(BetaOp::AddNote(Note {
        text: text.to_owned(),
    }));
    fixture
        .runtime
        .block_on(store.submit(GLOBAL, note))
        .expect("noted");
}

fn queue_note(fixture: &Fixture, store: &Store, text: &str) {
    let mut note = batch();
    note.push::<Beta>(BetaOp::QueueNote(Note {
        text: text.to_owned(),
    }));
    fixture
        .runtime
        .block_on(store.submit(QUEUE, note))
        .expect("noted");
}

/// Notes in every database, long enough to fill many pages.
fn fill(fixture: &Fixture, store: &Store, id: AccountId, notes: usize) {
    for number in 0..notes {
        let text = format!("{number} {}", "x".repeat(1500));
        add_note(fixture, store, &text);
        queue_note(fixture, store, &text);
        fixture.keep_note(store, id, &text);
    }
}

/// Drops `store` without closing it, as a crash would leave the data
/// directory, and opens it again once its lock is released.
fn reopen_after_crash(fixture: &Fixture, store: Store) -> Store {
    drop(store);
    for _ in 0..5000 {
        match fixture.open_with_keys(&[1]) {
            Err(StoreError::Locked { .. }) => std::thread::sleep(Duration::from_millis(1)),
            opened => return opened.expect("reopened"),
        }
    }
    panic!("the lock of the dropped store was never released");
}

fn server_dek_generations(fixture: &Fixture) -> Vec<KeyGeneration> {
    let bytes = std::fs::read(fixture.data().join(tree::SERVER_KEYS)).expect("server.keys");
    let decoded = server_keys::decode(&bytes, &fixture.keys(&[1])).expect("decodes");
    decoded.server_deks.generations().collect()
}

/// The account DEK generations the keyring of `id` gives, retired ones
/// left out.
fn account_dek_generations(store: &Store, id: AccountId) -> Vec<KeyGeneration> {
    let state = store.state().expect("open");
    let global = lock(&state.global.writer);
    let copies = keyring::recorded_copies(&global, Some(id)).expect("read");
    let (account_keyring, _) =
        keyring::account_keys(copies, &state.master_keys, id).expect("the account keys");
    account_keyring.generations().collect()
}

fn newest(store: &Store, name: DatabaseName) -> KeyGeneration {
    *store
        .page_key_state(name)
        .expect("open")
        .seals_made
        .keys()
        .next_back()
        .expect("a live generation")
}

fn notes_in(fixture: &Fixture, store: &Store, name: DatabaseName) -> i64 {
    let table = match name {
        DatabaseName::Global => "beta_notes",
        DatabaseName::Queue => "beta_queue_notes",
        DatabaseName::Account(_) => "beta_account_notes",
        DatabaseName::Shadow => panic!("no note is in the sample"),
    };
    fixture.count(store, name, &format!("SELECT count(*) FROM {table}"))
}

/// The account DEK generation the blob file at `path` is sealed under.
fn blob_generation(path: &std::path::Path) -> KeyGeneration {
    let bytes = std::fs::read(path).expect("blob file");
    let header = BlobHeader::parse(&bytes[..BLOB_HEADER_LEN]).expect("a blob header");
    assert_eq!(header.key_kind(), KeyKind::AccountDek);
    header.key_generation()
}

/// Both futures, polled together until both are done.
async fn both<A: Future, B: Future>(first: A, second: B) -> (A::Output, B::Output) {
    let mut first = pin!(first);
    let mut second = pin!(second);
    let (mut first_done, mut second_done) = (None, None);
    std::future::poll_fn(|context| {
        if first_done.is_none()
            && let Poll::Ready(output) = first.as_mut().poll(context)
        {
            first_done = Some(output);
        }
        if second_done.is_none()
            && let Poll::Ready(output) = second.as_mut().poll(context)
        {
            second_done = Some(output);
        }
        if first_done.is_some() && second_done.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    (
        first_done.expect("polled to the end"),
        second_done.expect("polled to the end"),
    )
}

const PAUSE_TIMEOUT: Duration = Duration::from_secs(30);

// Ceiling approach, crash during the switch

#[test]
fn a_page_key_at_the_threshold_rotates_once_and_writes_go_on() {
    let fixture = Fixture::new("maintain-ceiling");
    let id = account(1);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fill(&fixture, &store, id, 3);
    // Reopened after a crash, each page key counts from its persisted
    // reservation, which is above the threshold below.
    let store = reopen_after_crash(&fixture, store);
    fixture.keep_note(&store, id, "opens the account database");
    let threshold = SEAL_RESERVATION;
    for name in [GLOBAL, QUEUE, DatabaseName::Account(id)] {
        let seals = store.page_key_state(name).expect("open").seals_made[&generation(1)];
        assert!(seals >= threshold, "{name}: {seals} seals");
    }

    let report = clean(maintain(&fixture, &store, rotating_at(threshold)));
    assert_eq!(report.server_dek_rotations, [generation(2)]);
    assert_eq!(report.account_dek_rotations, [(id, generation(2))]);
    for name in [GLOBAL, QUEUE, DatabaseName::Account(id)] {
        assert_eq!(newest(&store, name), generation(2), "{name}");
    }
    // The sweep of these small databases ends in the same call, and the old
    // generations go with it.
    assert_eq!(report.retired_server_deks, [generation(1)]);
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    assert_eq!(server_dek_generations(&fixture), [generation(2)]);
    assert_eq!(account_dek_generations(&store, id), [generation(2)]);

    // Writes go on, and the next call does not rotate again: the new page
    // keys are far below the threshold.
    fill(&fixture, &store, id, 1);
    let again = clean(maintain(&fixture, &store, rotating_at(threshold)));
    assert!(again.server_dek_rotations.is_empty());
    assert!(again.account_dek_rotations.is_empty());
    fixture.close(store);

    let store = fixture.open();
    let after_restart = clean(maintain(&fixture, &store, rotating_at(threshold)));
    assert!(after_restart.server_dek_rotations.is_empty());
    for (name, notes) in [(GLOBAL, 4), (QUEUE, 4), (DatabaseName::Account(id), 5)] {
        assert_eq!(notes_in(&fixture, &store, name), notes, "{name}");
        assert!(
            store
                .page_key_state(name)
                .expect("open")
                .retired
                .contains(&generation(1)),
            "{name}"
        );
    }
    fixture.close(store);
}

#[test]
fn a_server_dek_switch_cut_by_a_crash_completes_without_a_second_generation() {
    let fixture = Fixture::new("maintain-crash-server");
    let store = fixture.open();
    add_note(&fixture, &store, "before the rotation");
    queue_note(&fixture, &store, "before the rotation");
    let store = reopen_after_crash(&fixture, store);
    // `server.keys` gets generation 2 and `global.db` learns it; the
    // process dies before `queue.db` does.
    let state = Arc::clone(store.state().expect("open"));
    state.queue.stop_writes("forced".to_owned());
    let cut = maintain(&fixture, &store, rotating_at(SEAL_RESERVATION));
    assert!(cut.failed(MaintenanceStep::Rotation), "{:?}", cut.failures);
    assert!(state.global.has_generation(generation(2)));
    assert!(!state.queue.has_generation(generation(2)));
    assert_eq!(
        server_dek_generations(&fixture),
        [generation(1), generation(2)]
    );
    drop(state);

    let store = reopen_after_crash(&fixture, store);
    for name in [GLOBAL, QUEUE] {
        assert_eq!(newest(&store, name), generation(2), "{name}");
    }
    // Not the lowered threshold: the reservation a restart persists for
    // generation 2 is itself as large, and would make it rotate again.
    let report = clean(maintain(&fixture, &store, never_rotating()));
    assert!(
        report.server_dek_rotations.is_empty(),
        "{:?}",
        report.server_dek_rotations
    );
    assert_eq!(report.retired_server_deks, [generation(1)]);
    assert_eq!(server_dek_generations(&fixture), [generation(2)]);
    for name in [GLOBAL, QUEUE] {
        assert_eq!(notes_in(&fixture, &store, name), 1, "{name}");
    }
    fixture.close(store);
    fixture.close(fixture.open());
}

#[test]
fn a_server_dek_switch_cut_part_way_is_completed_by_the_next_call() {
    let fixture = Fixture::new("maintain-resume-server");
    let store = fixture.open();
    add_note(&fixture, &store, "before the rotation");
    let store = reopen_after_crash(&fixture, store);
    let state = Arc::clone(store.state().expect("open"));
    state.queue.stop_writes("forced".to_owned());
    let cut = maintain(&fixture, &store, rotating_at(SEAL_RESERVATION));
    assert!(cut.failed(MaintenanceStep::Rotation), "{:?}", cut.failures);
    assert!(!state.queue.has_generation(generation(2)));
    state.queue.resume_writes();
    let report = clean(maintain(&fixture, &store, never_rotating()));
    assert!(report.server_dek_rotations.is_empty());
    assert!(state.queue.has_generation(generation(2)));
    assert_eq!(report.retired_server_deks, [generation(1)]);
    assert_eq!(server_dek_generations(&fixture), [generation(2)]);
    drop(state);
    fixture.close(store);
}

#[test]
fn an_account_dek_switch_cut_by_a_crash_completes_without_a_second_generation() {
    let fixture = Fixture::new("maintain-crash-account");
    let id = account(2);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "before the rotation");
    let store = reopen_after_crash(&fixture, store);
    fixture.keep_note(&store, id, "opens the account database");
    // The keyring op recording generation 2 commits; the process dies
    // before the account database learns it.
    let database = {
        let state = store.state().expect("open");
        Arc::clone(&lock(&state.accounts)[&id].database)
    };
    database.stop_writes("forced".to_owned());
    let cut = maintain(&fixture, &store, rotating_at(SEAL_RESERVATION));
    assert!(cut.failed(MaintenanceStep::Rotation), "{:?}", cut.failures);
    assert!(!database.has_generation(generation(2)));
    assert_eq!(
        account_dek_generations(&store, id),
        [generation(1), generation(2)]
    );
    drop(database);

    let store = reopen_after_crash(&fixture, store);
    fixture.keep_note(&store, id, "after the restart");
    assert_eq!(newest(&store, DatabaseName::Account(id)), generation(2));
    let report = clean(maintain(&fixture, &store, rotating_at(SEAL_RESERVATION)));
    assert!(report.account_dek_rotations.is_empty());
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    assert_eq!(account_dek_generations(&store, id), [generation(2)]);
    assert_eq!(notes_in(&fixture, &store, DatabaseName::Account(id)), 3);
    fixture.close(store);
}

#[test]
fn an_account_rotation_that_failed_on_its_database_is_completed_by_the_next_call() {
    let fixture = Fixture::new("maintain-rotate-retry");
    let id = account(3);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let database = {
        let state = store.state().expect("open");
        Arc::clone(&lock(&state.accounts)[&id].database)
    };
    database.stop_writes("forced".to_owned());
    let rotate = || {
        fixture.runtime.block_on(store.rotate_account_dek(
            id,
            Actor::new(Principal::System),
            Origin::System,
            AT_UNIX_MS,
        ))
    };
    assert!(matches!(rotate(), Err(StoreError::WritesStopped { .. })));
    database.resume_writes();
    assert_eq!(rotate().expect("completed"), generation(2));
    assert!(database.has_generation(generation(2)));
    assert_eq!(
        account_dek_generations(&store, id),
        [generation(1), generation(2)]
    );
    drop(database);
    fixture.close(store);
}

// Sweep

#[test]
fn the_sweep_runs_in_bounded_steps_across_calls_while_reads_and_writes_go_on() {
    let fixture = Fixture::new("maintain-sweep");
    let id = account(4);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fill(&fixture, &store, id, 12);
    fixture.close(store);
    // Every page of the files is under generation 1 now.
    let store = fixture.open();
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    fixture
        .runtime
        .block_on(store.rotate_account_dek(
            id,
            Actor::new(Principal::System),
            Origin::System,
            AT_UNIX_MS,
        ))
        .expect("rotated");
    // Maintenance works on the open account databases only.
    fixture.keep_note(&store, id, "opens the account database");

    let settings = MaintenanceSettings {
        sweep_steps: 1,
        sweep_pages: 4,
        ..never_rotating()
    };
    let mut calls = 0;
    let mut resealed = 0;
    let (mut server_retired, mut account_retired) = (false, false);
    while !(server_retired && account_retired) {
        let report = clean(maintain(&fixture, &store, settings));
        calls += 1;
        // One step of four pages per database and call.
        assert!(report.pages_resealed <= 3 * 4, "{}", report.pages_resealed);
        resealed += report.pages_resealed;
        server_retired |= report.retired_server_deks == [generation(1)];
        account_retired |= report.retired_account_deks == [(id, generation(1))];
        // Reads and writes go on between the steps.
        assert_eq!(notes_in(&fixture, &store, GLOBAL), 12 + calls - 1);
        add_note(&fixture, &store, &format!("written between steps {calls}"));
        assert!(calls < 1000, "the sweep does not converge");
    }
    assert!(calls > 3, "the sweep took {calls} calls");
    assert!(resealed > 12, "{resealed} pages re-sealed");
    fixture.close(store);

    let store = fixture.open();
    assert_eq!(notes_in(&fixture, &store, GLOBAL), 12 + calls);
    assert_eq!(notes_in(&fixture, &store, DatabaseName::Account(id)), 13);
    for name in [GLOBAL, QUEUE, DatabaseName::Account(id)] {
        let state = store.page_key_state(name).expect("open");
        assert!(state.retired.contains(&generation(1)), "{name}");
        assert!(!state.seals_made.contains_key(&generation(1)), "{name}");
    }
    fixture.close(store);
}

// Account retirement, retirement guard

#[test]
fn account_blobs_are_resealed_in_place_and_the_generation_retires() {
    let fixture = Fixture::new("maintain-account-blobs");
    let id = account(5);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let content = b"a blob sealed under generation 1".to_vec();
    let written = fixture
        .runtime
        .block_on(store.write_account_blob(id, Cursor::new(content.clone())))
        .expect("written");
    let path = account_blob_root(&fixture.data(), id).join(account_blob_relative(&written.id));
    let header = |path: &std::path::Path| {
        let bytes = std::fs::read(path).expect("blob file");
        BlobHeader::parse(&bytes[..BLOB_HEADER_LEN]).expect("a blob header")
    };
    assert_eq!(header(&path).key_generation(), generation(1));
    fixture
        .runtime
        .block_on(store.rotate_account_dek(
            id,
            Actor::new(Principal::System),
            Origin::System,
            AT_UNIX_MS,
        ))
        .expect("rotated");
    let retire = |generation: KeyGeneration| {
        fixture.runtime.block_on(store.retire_account_dek(
            id,
            generation,
            Actor::new(Principal::System),
            Origin::System,
            AT_UNIX_MS,
        ))
    };
    let early = retire(generation(1));
    assert!(
        matches!(&early, Err(StoreError::AccountDekNotRetirable { reason, .. })
            if *reason == NotRetirable::AccountBlobSealed),
        "{early:?}"
    );

    let report = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(report.blobs_resealed, 1);
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    let resealed = header(&path);
    assert_eq!(resealed.key_kind(), KeyKind::AccountDek);
    assert_eq!(resealed.key_generation(), generation(2));
    let (_, opened) = fixture
        .runtime
        .block_on(store.open_account_blob(id, written.id, Vec::new()))
        .expect("opens under the same id");
    assert_eq!(opened, content);
    assert_eq!(
        fixture.count(
            &store,
            GLOBAL,
            &format!("SELECT count(*) FROM {RETIRED_KEYS_TABLE}")
        ),
        1
    );
    let again = retire(generation(1));
    assert!(
        matches!(&again, Err(StoreError::AccountDekNotRetirable { reason, .. })
            if *reason == NotRetirable::NotLive),
        "{again:?}"
    );
    fixture.close(store);

    let store = fixture.open();
    assert_eq!(account_dek_generations(&store, id), [generation(2)]);
    let (_, opened) = fixture
        .runtime
        .block_on(store.open_account_blob(id, written.id, Vec::new()))
        .expect("opens after a restart");
    assert_eq!(opened, content);
    assert!(
        store
            .page_key_state(DatabaseName::Account(id))
            .expect("open")
            .retired
            .contains(&generation(1))
    );
    fixture.close(store);
}

#[test]
fn a_generation_a_page_still_names_is_refused_typed_and_stays() {
    let fixture = Fixture::new("maintain-retire-guard");
    let id = account(6);
    let store = fixture.open();
    fixture.create_account(&store, id);
    for number in 0..8 {
        fixture.keep_note(&store, id, &format!("{number} {}", "y".repeat(1500)));
    }
    fixture.close(store);
    // The account's pages are in its file, under generation 1. A blob
    // write seals under generation 1 and waits while the account rotates
    // and both retirements are refused.
    let store = fixture.open();
    fixture.keep_note(&store, id, "opens the account database");
    store
        .arm_pause(PausePoint::AccountBlobSealed)
        .expect("armed");
    let content = b"sealed under generation 1".to_vec();
    let (written, (refused, newest)) = fixture.runtime.block_on(both(
        store.write_account_blob(id, Cursor::new(content.clone())),
        async {
            assert!(
                store
                    .wait_paused(PausePoint::AccountBlobSealed, PAUSE_TIMEOUT)
                    .expect("open"),
                "the write reached its pause point"
            );
            store
                .rotate_account_dek(
                    id,
                    Actor::new(Principal::System),
                    Origin::System,
                    AT_UNIX_MS,
                )
                .await
                .expect("rotated");
            let retire = |generation: KeyGeneration| {
                store.retire_account_dek(
                    id,
                    generation,
                    Actor::new(Principal::System),
                    Origin::System,
                    AT_UNIX_MS,
                )
            };
            let refused = retire(generation(1)).await;
            let newest = retire(generation(2)).await;
            store
                .release_pause(PausePoint::AccountBlobSealed)
                .expect("released");
            (refused, newest)
        },
    ));
    assert!(
        matches!(&refused, Err(StoreError::AccountDekNotRetirable { account, generation: g, reason })
            if *account == id && *g == generation(1) && *reason == NotRetirable::PageSealed),
        "{refused:?}"
    );
    assert!(
        matches!(&newest, Err(StoreError::AccountDekNotRetirable { reason, .. })
            if *reason == NotRetirable::Newest),
        "{newest:?}"
    );
    let state = store
        .page_key_state(DatabaseName::Account(id))
        .expect("open");
    assert!(state.retired.is_empty());
    assert_eq!(
        account_dek_generations(&store, id),
        [generation(1), generation(2)]
    );
    fixture.keep_note(&store, id, "still writable");
    // The blob sealed under generation 1 is published: the refused
    // retirement left nothing marked.
    let written = written.expect("published");
    let path = account_blob_root(&fixture.data(), id).join(account_blob_relative(&written.id));
    assert_eq!(blob_generation(&path), generation(1));
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(notes_in(&fixture, &store, DatabaseName::Account(id)), 10);
    let (_, opened) = fixture
        .runtime
        .block_on(store.open_account_blob(id, written.id, Vec::new()))
        .expect("opens");
    assert_eq!(opened, content);
    fixture.close(store);
}

#[test]
fn an_account_retirement_cut_before_its_keyring_op_completes_after_a_restart() {
    let fixture = Fixture::new("maintain-retire-crash");
    let id = account(10);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let content = b"a blob sealed under generation 1".to_vec();
    let written = fixture
        .runtime
        .block_on(store.write_account_blob(id, Cursor::new(content.clone())))
        .expect("written");
    fixture
        .runtime
        .block_on(store.rotate_account_dek(
            id,
            Actor::new(Principal::System),
            Origin::System,
            AT_UNIX_MS,
        ))
        .expect("rotated");
    // The account database retires generation 1; the keyring op recording
    // it cannot commit, and the process dies.
    let state = Arc::clone(store.state().expect("open"));
    state.global.stop_writes("forced".to_owned());
    let cut = maintain(&fixture, &store, never_rotating());
    assert!(
        cut.failed(MaintenanceStep::Retirement),
        "{:?}",
        cut.failures
    );
    assert!(
        store
            .page_key_state(DatabaseName::Account(id))
            .expect("open")
            .retired
            .contains(&generation(1))
    );
    drop(state);

    let store = reopen_after_crash(&fixture, store);
    assert_eq!(
        account_dek_generations(&store, id),
        [generation(1), generation(2)]
    );
    fixture.keep_note(&store, id, "the account opens");
    let report = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    assert_eq!(account_dek_generations(&store, id), [generation(2)]);
    let (_, opened) = fixture
        .runtime
        .block_on(store.open_account_blob(id, written.id, Vec::new()))
        .expect("opens");
    assert_eq!(opened, content);
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(notes_in(&fixture, &store, DatabaseName::Account(id)), 2);
    fixture.close(store);
}

// Maintain report

#[test]
fn a_failing_step_is_reported_with_its_database_and_the_others_run() {
    let fixture = Fixture::new("maintain-report");
    let id = account(7);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let state = Arc::clone(store.state().expect("open"));
    state.queue.stop_writes("forced".to_owned());
    let report = maintain(&fixture, &store, never_rotating());
    assert!(!report.failures.is_empty());
    assert!(
        report
            .failures
            .iter()
            .all(|failure| failure.database == Some(QUEUE)),
        "{:?}",
        report.failures
    );
    for step in [
        MaintenanceStep::OplogRetention,
        MaintenanceStep::IntentPruning,
    ] {
        assert!(report.failed(step), "{step:?}: {:?}", report.failures);
    }
    // The steps before, after and on the other databases ran.
    assert!(report.wall_clock_high_water_unix_ms.is_some());
    assert!(!report.failed(MaintenanceStep::WallClock));
    assert!(!report.failed(MaintenanceStep::IdleAccountClose));
    assert_eq!(report.blob_collections, 2, "queue.db and the account");
    state.queue.resume_writes();
    clean(maintain(&fixture, &store, never_rotating()));
    drop(state);
    fixture.close(store);
}

#[test]
fn the_maintenance_call_closes_idle_accounts_and_never_keeps_one_open() {
    let fixture = Fixture::new("maintain-idle");
    let id = account(8);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(store.open_accounts().expect("open"), [id]);
    store.wait_released(id);
    fixture.clock.elapse(crate::ACCOUNT_IDLE_CLOSE);
    let report = closing(|| clean(maintain(&fixture, &store, never_rotating())));
    assert_eq!(report.accounts_closed, [id]);
    assert_eq!(store.open_accounts().expect("open"), []);
    fixture.close(store);
}

// Queue blob and account blob writes against a retirement

#[test]
fn a_queue_blob_sealed_before_a_retirement_fails_typed_and_its_retry_succeeds() {
    let fixture = Fixture::new("maintain-queue-blob");
    let store = fixture.open();
    store.arm_pause(PausePoint::QueueBlobSealed).expect("armed");
    let (written, retired) = fixture.runtime.block_on(both(
        store.write_queue_blob(Cursor::new(b"sealed under generation 1".to_vec())),
        async {
            assert!(
                store
                    .wait_paused(PausePoint::QueueBlobSealed, PAUSE_TIMEOUT)
                    .expect("open"),
                "the write reached its pause point"
            );
            store.rotate_server_dek().await?;
            let retired = store.retire_server_dek(generation(1)).await;
            store
                .release_pause(PausePoint::QueueBlobSealed)
                .expect("released");
            retired
        },
    ));
    retired.expect("no published queue blob holds generation 1");
    assert!(
        matches!(written, Err(StoreError::QueueBlobKeyRetired { generation: g }) if g == generation(1)),
        "{written:?}"
    );
    let blobs = fixture.data().join(tree::QUEUE_BLOBS);
    assert_eq!(std::fs::read_dir(&blobs).expect("listed").count(), 0);

    let content = b"written again".to_vec();
    let again = fixture
        .runtime
        .block_on(store.write_queue_blob(Cursor::new(content.clone())))
        .expect("the retry succeeds");
    let (_, opened) = fixture
        .runtime
        .block_on(store.open_queue_blob(again.id, Vec::new()))
        .expect("opens");
    assert_eq!(opened, content);
    fixture.close(store);
}

#[test]
fn an_account_blob_sealed_before_a_retirement_fails_typed_and_its_retry_succeeds() {
    let fixture = Fixture::new("maintain-account-blob");
    let id = account(9);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    store
        .arm_pause(PausePoint::AccountBlobSealed)
        .expect("armed");
    let content = b"sealed under generation 1".to_vec();
    let (written, report) = fixture.runtime.block_on(both(
        store.write_account_blob(id, Cursor::new(content.clone())),
        async {
            assert!(
                store
                    .wait_paused(PausePoint::AccountBlobSealed, PAUSE_TIMEOUT)
                    .expect("open"),
                "the write reached its pause point"
            );
            store
                .rotate_account_dek(
                    id,
                    Actor::new(Principal::System),
                    Origin::System,
                    AT_UNIX_MS,
                )
                .await
                .expect("rotated");
            let report = store.maintain_with(&NoAlerts, never_rotating()).await;
            store
                .release_pause(PausePoint::AccountBlobSealed)
                .expect("released");
            report
        },
    ));
    let report = clean(report.expect("open"));
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    assert!(
        matches!(written, Err(StoreError::AccountBlobKeyRetired { account, generation: g })
            if account == id && g == generation(1)),
        "{written:?}"
    );
    let again = fixture
        .runtime
        .block_on(store.write_account_blob(id, Cursor::new(content.clone())))
        .expect("the retry succeeds");
    let (_, opened) = fixture
        .runtime
        .block_on(store.open_account_blob(id, again.id, Vec::new()))
        .expect("opens");
    assert_eq!(opened, content);
    fixture.close(store);
}

// Clock ahead, then back

/// The intent handlers of the note fan-out.
fn intent_registry() -> Arc<IntentRegistry> {
    Arc::new(
        IntentRegistry::builder()
            .handler(GlobalNotes)
            .handler(QueueNotes)
            .handler(FlakyNotes::default())
            .build()
            .expect("one handler per kind"),
    )
}

fn intent_account(number: u64) -> AccountId {
    AccountId::from_allocated(std::num::NonZeroU64::new(number).expect("non-zero"))
}

fn account_notes(fixture: &oplog_test_support::Fixture, store: &Store, number: u64) -> i64 {
    fixture.count(
        store,
        DatabaseName::Account(intent_account(number)),
        "beta_account_notes",
    )
}

fn applied_records(fixture: &oplog_test_support::Fixture, store: &Store, number: u64) -> i64 {
    fixture.count(
        store,
        DatabaseName::Account(intent_account(number)),
        "store_applied_intents",
    )
}

#[test]
fn a_clock_run_ahead_then_set_back_never_runs_a_pruned_flow_again() {
    let fixture = oplog_test_support::Fixture::new("maintain-clock");
    let registry = Arc::new(every_family().build().expect("the families register"));
    let intents = intent_registry();
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let open = |clock: &Arc<ManualClock>| {
        fixture
            .open_with_intents(
                "clock",
                &registry,
                &intents,
                Arc::clone(clock) as Arc<dyn Clock>,
            )
            .expect("opened")
    };
    let store = open(&clock);
    fixture.create_account_keys(&store, intent_account(1));
    let maintain = |store: &Store| {
        fixture
            .run(store.maintain_with(&NoAlerts, never_rotating()))
            .expect("open")
    };

    // A flow whose follow-up applies in account 1 and fails in account 2,
    // which has no keys yet: the intent stays open.
    let id = IntentId::new("jump").expect("an intent id");
    let fan_out = NoteFanOut {
        text: "jump".to_owned(),
        accounts: vec![intent_account(1), intent_account(2)],
        server: false,
        home: false,
    };
    let at = |unix_ms| Batch::new(Actor::new(Principal::System), Origin::System, unix_ms);
    let started = fixture
        .run(store.start_intent::<GlobalNotes>(id.clone(), &fan_out, at(AT_UNIX_MS)))
        .expect("started");
    assert!(matches!(started, IntentStart::Started(_)));
    assert!(
        fixture
            .run(store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &id))
            .is_err()
    );
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    assert_eq!(applied_records(&fixture, &store, 1), 1);
    let positions = fixture.positions(&store, DatabaseName::Global);

    // The clock runs far ahead, as far as time passes by the monotonic
    // clock: the call records the mark, prunes the applied record, and
    // reports the intent expired.
    let far = INTENT_APPLIED_RETENTION + Duration::from_secs(86_400);
    let ahead = AT_UNIX_MS + i64::try_from(far.as_millis()).expect("fits");
    clock.elapse(far);
    let report = maintain(&store);
    assert_eq!(report.wall_clock_high_water_unix_ms, Some(ahead));
    assert_eq!(applied_records(&fixture, &store, 1), 0);
    assert!(matches!(
        &report.intents.failed[..],
        [failed] if matches!(failed.failure, IntentFailure::Expired { created_at_unix_ms: AT_UNIX_MS })
    ));
    // Op log retention reads positions, not the clock: nothing went.
    assert_eq!(report.oplog_truncated, 0);
    assert_eq!(fixture.positions(&store, DatabaseName::Global), positions);

    // Set back, with account 2 now able to take its follow-up: the flow
    // stays expired and account 1 gets no second note.
    // By the clock alone the flow would be inside its run window again.
    let set_back = AT_UNIX_MS + 60 * 60 * 1000;
    assert!(
        Duration::from_millis(u64::try_from(set_back - AT_UNIX_MS).expect("later"))
            < INTENT_RUN_WINDOW
    );
    clock.set(set_back);
    fixture.create_account_keys(&store, intent_account(2));
    let report = maintain(&store);
    assert_eq!(report.wall_clock_high_water_unix_ms, Some(ahead));
    assert!(matches!(
        &report.intents.failed[..],
        [failed] if matches!(failed.failure, IntentFailure::Expired { .. })
    ));
    let rerun = fixture.run(store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &id));
    assert!(
        matches!(&rerun, Err(StoreError::IntentFailed(failed))
            if matches!(failed.failure, IntentFailure::Expired { .. })),
        "{rerun:?}"
    );
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    assert_eq!(account_notes(&fixture, &store, 2), 0);

    // A flow started now is dated by the mark, so it is not expired.
    let later = IntentId::new("later").expect("an intent id");
    let fan_out = NoteFanOut {
        text: "later".to_owned(),
        accounts: vec![intent_account(2)],
        server: false,
        home: false,
    };
    fixture
        .run(store.start_intent::<GlobalNotes>(later.clone(), &fan_out, at(clock.now_unix_ms())))
        .expect("started");
    let record = fixture
        .run(store.intent(IntentKind::TEST_GLOBAL_NOTES, &later))
        .expect("read")
        .expect("recorded");
    assert_eq!(record.created_at_unix_ms, ahead);
    assert_eq!(
        fixture
            .run(store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &later))
            .expect("ran"),
        IntentRun::Completed
    );
    assert_eq!(account_notes(&fixture, &store, 2), 1);
    fixture.close(store);

    // The mark survives a restart: the startup sweep reports the flow
    // expired, and runs nothing.
    let store = open(&clock);
    assert!(matches!(
        &store.intent_sweep().failed[..],
        [failed] if matches!(failed.failure, IntentFailure::Expired { .. })
    ));
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    fixture.close(store);
}

// The re-seal walk against rotations, retirements and the collection

/// Runs a maintenance call of `store` on a thread of its own until it
/// stops at `point`, then `meanwhile`, then releases it; returns the
/// call's report and what `meanwhile` returned. The call's future is
/// polled on its own runtime, so the test may block while it waits.
fn maintain_paused_at<T>(
    store: &Store,
    point: PausePoint,
    meanwhile: impl FnOnce() -> T,
) -> (MaintenanceReport, T) {
    store.arm_pause(point).expect("armed");
    std::thread::scope(|scope| {
        let maintaining =
            scope.spawn(|| runtime().block_on(store.maintain_with(&NoAlerts, never_rotating())));
        assert!(
            store.wait_paused(point, PAUSE_TIMEOUT).expect("open"),
            "the call reached {point:?}"
        );
        let done = meanwhile();
        store.release_pause(point).expect("released");
        let report = maintaining.join().expect("no panic").expect("open");
        (report, done)
    })
}

/// Writes a blob of `id` holding `content`, sealed under its newest
/// generation, and returns its id and its path.
fn write_blob(
    fixture: &Fixture,
    store: &Store,
    id: AccountId,
    content: &[u8],
) -> (BlobId, std::path::PathBuf) {
    let written = fixture
        .runtime
        .block_on(store.write_account_blob(id, Cursor::new(content.to_vec())))
        .expect("written");
    let path = account_blob_root(&fixture.data(), id).join(account_blob_relative(&written.id));
    (written.id, path)
}

fn rotate_account(fixture: &Fixture, store: &Store, id: AccountId) -> KeyGeneration {
    fixture
        .runtime
        .block_on(store.rotate_account_dek(
            id,
            Actor::new(Principal::System),
            Origin::System,
            AT_UNIX_MS,
        ))
        .expect("rotated")
}

fn open_blob(fixture: &Fixture, store: &Store, id: AccountId, blob: BlobId) -> Vec<u8> {
    let (_, opened) = fixture
        .runtime
        .block_on(store.open_account_blob(id, blob, Vec::new()))
        .expect("opens");
    opened
}

#[test]
fn a_blob_resealed_under_a_generation_retiring_meanwhile_is_not_published() {
    let fixture = Fixture::new("maintain-reseal-fence");
    let id = account(11);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let content = b"a blob sealed under generation 1";
    let (blob, path) = write_blob(&fixture, &store, id, content);
    rotate_account(&fixture, &store, id);
    let (report, ()) = maintain_paused_at(&store, PausePoint::AccountBlobResealed, || {
        // The walk's copy is sealed under generation 2; a newer one comes
        // and the retirement of 2 starts before it publishes.
        assert_eq!(rotate_account(&fixture, &store, id), generation(3));
        let state = store.state().expect("open");
        assert!(mark_all_retiring(state, id, &[generation(2)]));
    });
    let report = clean(report);
    assert_eq!(report.blobs_resealed, 0);
    assert!(report.retired_account_deks.is_empty());
    assert_eq!(blob_generation(&path), generation(1));
    assert_eq!(open_blob(&fixture, &store, id, blob), content);

    // The next call walks again under generation 3.
    let report = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(report.blobs_resealed, 1);
    assert_eq!(
        report.retired_account_deks,
        [(id, generation(1)), (id, generation(2))]
    );
    assert_eq!(blob_generation(&path), generation(3));
    assert_eq!(open_blob(&fixture, &store, id, blob), content);
    fixture.close(store);
}

#[test]
fn a_blob_collected_while_its_reseal_waits_to_publish_stays_deleted() {
    let fixture = Fixture::new("maintain-reseal-collect");
    let id = account(12);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    // No row names the blob: the collection may delete it.
    let (blob, path) = write_blob(&fixture, &store, id, b"an unreferenced blob");
    rotate_account(&fixture, &store, id);
    let at_once = CollectionSettings {
        grace: Duration::ZERO,
        min_interval: Duration::ZERO,
        ..CollectionSettings::DEFAULT
    };
    let name = DatabaseName::Account(id);
    let first = fixture
        .runtime
        .block_on(store.collect_blobs_with(name, at_once))
        .expect("a first pass");
    assert_eq!(first.deleted_blobs, 0, "a first pass only marks it");

    let (report, collected) = std::thread::scope(|scope| {
        let mut collecting = None;
        let (report, ()) = maintain_paused_at(&store, PausePoint::AccountBlobResealChecked, || {
            collecting =
                Some(scope.spawn(|| runtime().block_on(store.collect_blobs_with(name, at_once))));
            // Were the collection free to delete now, the walk's rename
            // would bring the blob back once released.
            std::thread::sleep(Duration::from_millis(200));
        });
        let collected = collecting.expect("spawned").join().expect("no panic");
        (report, collected)
    });
    let report = clean(report);
    assert_eq!(report.blobs_resealed, 1);
    assert_eq!(collected.expect("collected").deleted_blobs, 1);
    assert!(!path.exists(), "the collected blob stays deleted");
    let reopened = fixture
        .runtime
        .block_on(store.open_account_blob(id, blob, Vec::new()));
    assert!(reopened.is_err());
    fixture.close(store);
}

#[test]
fn a_walk_vouches_only_for_generations_marked_before_it_started_and_since() {
    let fixture = Fixture::new("maintain-walk-epoch");
    let id = account(13);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let content = b"still under generation 1";
    let (blob, path) = write_blob(&fixture, &store, id, content);
    rotate_account(&fixture, &store, id);
    let state = Arc::clone(store.state().expect("open"));
    let database = Arc::clone(&lock(&state.accounts)[&id].database);
    let retire = |walked_since: u64| {
        fixture.runtime.block_on(store.retire_account_generation(
            id,
            Arc::clone(&database),
            generation(1),
            Some(walked_since),
            batch(),
        ))
    };
    let blob_sealed = |result: &Result<(), StoreError>| {
        matches!(result, Err(StoreError::AccountDekNotRetirable { reason, .. })
            if *reason == NotRetirable::AccountBlobSealed)
    };

    // A walk that started before generation 1 was marked: every header is
    // read, and the blob still under it refuses the retirement.
    let before = lock(&lock(&state.accounts)[&id].retiring).epoch();
    let refused = retire(before);
    assert!(blob_sealed(&refused), "{refused:?}");

    // A walk that started while it was marked, which was then unmarked and
    // marked again since: the same.
    assert!(mark_all_retiring(&state, id, &[generation(1)]));
    let marked = lock(&lock(&state.accounts)[&id].retiring).epoch();
    {
        let accounts = lock(&state.accounts);
        let mut marks = lock(&accounts[&id].retiring);
        assert!(marks.unmark(generation(1)));
        assert!(marks.mark(generation(1)));
    }
    let refused = retire(marked);
    assert!(blob_sealed(&refused), "{refused:?}");
    assert_eq!(blob_generation(&path), generation(1));
    assert_eq!(open_blob(&fixture, &store, id, blob), content);
    drop(database);
    drop(state);
    fixture.close(store);
}

#[test]
fn the_blob_walk_goes_on_across_calls_and_retires_only_once_through() {
    let fixture = Fixture::new("maintain-walk-calls");
    let id = account(14);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    let blobs: Vec<(BlobId, std::path::PathBuf, Vec<u8>)> = (0..6)
        .map(|number| {
            let content = format!("blob {number}").into_bytes();
            let (blob, path) = write_blob(&fixture, &store, id, &content);
            (blob, path, content)
        })
        .collect();
    // The walk examines one blob per call and finishes the fan-out
    // directory it is in, so each call re-seals one directory.
    let mut per_directory = std::collections::BTreeMap::<String, u64>::new();
    for (blob, _, _) in &blobs {
        let relative = account_blob_relative(blob);
        let directory = relative.rsplit_once('/').expect("a fan-out path").0;
        *per_directory.entry(directory.to_owned()).or_default() += 1;
    }
    assert!(per_directory.len() > 1);
    rotate_account(&fixture, &store, id);
    let one_blob = MaintenanceSettings {
        blob_reseals: 1,
        ..never_rotating()
    };
    for (directory, resealed) in &per_directory {
        let report = clean(maintain(&fixture, &store, one_blob));
        assert_eq!(report.blobs_resealed, *resealed, "{directory}");
        assert!(
            report.retired_account_deks.is_empty(),
            "retired before the walk was through, at {directory}"
        );
    }
    let report = clean(maintain(&fixture, &store, one_blob));
    assert_eq!(report.blobs_resealed, 0);
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    for (_, path, _) in &blobs {
        assert_eq!(blob_generation(path), generation(2));
    }
    fixture.close(store);
    let store = fixture.open();
    for (blob, _, content) in &blobs {
        assert_eq!(&open_blob(&fixture, &store, id, *blob), content);
    }
    fixture.close(store);
}

// Overlapping calls and rotations

#[test]
fn overlapping_maintenance_calls_never_run_together() {
    let fixture = Fixture::new("maintain-overlap");
    let id = account(15);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    write_blob(&fixture, &store, id, b"under generation 1");
    rotate_account(&fixture, &store, id);
    let (first, second) = maintain_paused_at(&store, PausePoint::AccountBlobResealed, || {
        maintain(&fixture, &store, never_rotating())
    });
    let second = clean(second);
    assert!(second.skipped);
    assert_eq!(second.wall_clock_high_water_unix_ms, None);
    assert_eq!(second.blobs_resealed, 0);
    let first = clean(first);
    assert!(!first.skipped);
    assert_eq!(first.blobs_resealed, 1);
    assert_eq!(first.retired_account_deks, [(id, generation(1))]);
    // Once the first is done, the next call runs.
    assert!(!clean(maintain(&fixture, &store, never_rotating())).skipped);
    fixture.close(store);
}

#[test]
fn a_crossing_another_rotation_answered_adds_no_generation() {
    let fixture = Fixture::new("maintain-crossing-once");
    let id = account(16);
    let store = fixture.open();
    fixture.create_account(&store, id);
    // Many small commits: generation 1 makes many more seals than the
    // files have pages, which is all a rotation's checkpoint seals.
    for number in 0..40 {
        let text = format!("note {number}");
        add_note(&fixture, &store, &text);
        queue_note(&fixture, &store, &text);
        fixture.keep_note(&store, id, &text);
    }
    let seals = |name: DatabaseName, of: KeyGeneration| {
        store
            .page_key_state(name)
            .expect("open")
            .seals_made
            .get(&of)
            .copied()
            .unwrap_or(0)
    };
    // Thresholds generation 1 reached: of both server databases, and of
    // the account's.
    let threshold = seals(GLOBAL, generation(1)).min(seals(QUEUE, generation(1)));
    let account_threshold = seals(DatabaseName::Account(id), generation(1));
    // The maintenance call saw the crossing; an operator's rotation
    // answers it before the call's own rotation takes the lock.
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    for name in [GLOBAL, QUEUE] {
        assert!(seals(name, generation(2)) < threshold, "{name}");
    }
    let server = fixture
        .runtime
        .block_on(store.rotate_server_dek_past(Some(threshold)))
        .expect("checked");
    assert_eq!(
        server,
        Rotation {
            generation: generation(2),
            added: false
        }
    );
    assert_eq!(
        server_dek_generations(&fixture),
        [generation(1), generation(2)]
    );
    rotate_account(&fixture, &store, id);
    assert!(seals(DatabaseName::Account(id), generation(2)) < account_threshold);
    let account_rotation = fixture
        .runtime
        .block_on(store.rotate_account_dek_past(id, Some(account_threshold), batch()))
        .expect("checked");
    assert_eq!(
        account_rotation,
        Rotation {
            generation: generation(2),
            added: false
        }
    );
    assert_eq!(
        account_dek_generations(&store, id),
        [generation(1), generation(2)]
    );
    fixture.close(store);
}

#[test]
fn a_completed_account_rotation_is_not_reported_as_a_new_generation() {
    let fixture = Fixture::new("maintain-rotation-report");
    let id = account(17);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "before the rotation");
    let store = reopen_after_crash(&fixture, store);
    fixture.keep_note(&store, id, "opens the account database");
    let database = {
        let state = store.state().expect("open");
        Arc::clone(&lock(&state.accounts)[&id].database)
    };
    database.stop_writes("forced".to_owned());
    let cut = maintain(&fixture, &store, rotating_at(SEAL_RESERVATION));
    assert!(cut.failed(MaintenanceStep::Rotation), "{:?}", cut.failures);
    assert!(cut.account_dek_rotations.is_empty());
    database.resume_writes();
    let report = clean(maintain(&fixture, &store, rotating_at(SEAL_RESERVATION)));
    assert!(database.has_generation(generation(2)));
    assert!(
        report.account_dek_rotations.is_empty(),
        "{:?}",
        report.account_dek_rotations
    );
    // Completed, the rotation's older generation goes the usual way.
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    drop(database);
    fixture.close(store);
}

// Retirement tries

#[test]
fn a_waiting_retirement_is_tried_again_only_after_its_interval() {
    let fixture = Fixture::new("maintain-retry-interval");
    let store = fixture.open();
    let (first, hash) = store
        .keyed_hasher(GammaTokens::LABEL, GammaTokens::SCOPE)
        .expect("hasher")
        .newest(b"a live token");
    let expires_at = fixture.clock.now_unix_ms() + millis(RETIREMENT_RETRY_INTERVAL * 100);
    fixture
        .runtime
        .block_on(store.submit(GLOBAL, GammaTokens.record_bounded(first, &hash, expires_at)))
        .expect("recorded");
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let waiting = |report: &MaintenanceReport| -> Vec<KeyGeneration> {
        report
            .retirements_waiting
            .iter()
            .map(|waiting| {
                assert!(
                    matches!(waiting.reason, StoreError::ServerDekNamed { .. }),
                    "{:?}",
                    waiting.reason
                );
                waiting.generation
            })
            .collect()
    };
    let tried = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(waiting(&tried), [generation(1)]);
    let not_yet = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(waiting(&not_yet), []);
    fixture.clock.elapse(RETIREMENT_RETRY_INTERVAL);
    let again = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(waiting(&again), [generation(1)]);
    assert!(again.retired_server_deks.is_empty());
    fixture.close(store);
}

#[test]
fn a_retirement_counts_pages_while_writes_go_on() {
    let fixture = Fixture::new("maintain-census");
    let id = account(18);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    rotate_account(&fixture, &store, id);
    let (report, ()) = maintain_paused_at(&store, PausePoint::RetirementCounting, || {
        let database = {
            let state = store.state().expect("open");
            Arc::clone(&lock(&state.accounts)[&id].database)
        };
        assert!(
            database.writer.try_lock().is_ok(),
            "the count holds the write connection"
        );
        fixture.keep_note(&store, id, "during the count");
    });
    let report = clean(report);
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    assert_eq!(notes_in(&fixture, &store, DatabaseName::Account(id)), 2);
    fixture.close(store);
}

#[test]
fn a_retirement_that_finds_pages_left_starts_the_sweep_pass_again() {
    let fixture = Fixture::new("maintain-census-resweep");
    let id = account(19);
    let store = fixture.open();
    fixture.create_account(&store, id);
    for number in 0..8 {
        fixture.keep_note(&store, id, &format!("{number} {}", "z".repeat(1500)));
    }
    fixture.close(store);
    // The account's pages are in its file, under generation 1.
    let store = fixture.open();
    fixture.keep_note(&store, id, "opens the account database");
    rotate_account(&fixture, &store, id);
    let database = {
        let state = store.state().expect("open");
        Arc::clone(&lock(&state.accounts)[&id].database)
    };
    database.skip_sweep_pass();
    let refused = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(refused.pages_resealed, 0);
    assert!(
        matches!(
            &refused.retirements_waiting[..],
            [RetirementWaiting {
                account: Some(account),
                reason: StoreError::AccountDekNotRetirable {
                    reason: NotRetirable::PageSealed,
                    ..
                },
                ..
            }] if *account == id
        ),
        "{:?}",
        refused.retirements_waiting
    );
    let resweep = clean(maintain(&fixture, &store, never_rotating()));
    assert!(resweep.pages_resealed > 0);
    fixture.clock.elapse(RETIREMENT_RETRY_INTERVAL);
    let retired = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(retired.retired_account_deks, [(id, generation(1))]);
    drop(database);
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(notes_in(&fixture, &store, DatabaseName::Account(id)), 9);
    fixture.close(store);
}

#[test]
fn only_a_refusal_that_passes_on_its_own_is_reported_waiting() {
    let account_refusal = |reason| StoreError::AccountDekNotRetirable {
        account: account(20),
        generation: generation(1),
        reason,
    };
    let server_refusal = |reason| StoreError::ServerDekNotRetirable {
        generation: generation(1),
        reason,
    };
    for reason in [NotRetirable::NotLive, NotRetirable::Newest] {
        assert!(!reason.passes());
        assert!(!retirement_waits(&account_refusal(reason)), "{reason}");
        assert!(!retirement_waits(&server_refusal(reason)), "{reason}");
    }
    for reason in [
        NotRetirable::QueueBlobSealed,
        NotRetirable::AccountBlobSealed,
        NotRetirable::PageSealed,
        NotRetirable::WalSealed,
    ] {
        assert!(reason.passes());
        assert!(retirement_waits(&account_refusal(reason)), "{reason}");
        assert!(retirement_waits(&server_refusal(reason)), "{reason}");
    }
}

#[test]
fn a_recorded_retirement_reaches_memory_and_is_never_recorded_twice() {
    let fixture = Fixture::new("maintain-retire-once");
    let id = account(21);
    let store = fixture.open();
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "a note");
    rotate_account(&fixture, &store, id);
    let keyring_ops = |store: &Store| {
        fixture.count(
            store,
            GLOBAL,
            &format!(
                "SELECT count(*) FROM {OPLOG_TABLE} WHERE family = {}",
                FamilyId::KEYRING.code()
            ),
        )
    };
    let report = clean(maintain(&fixture, &store, never_rotating()));
    assert_eq!(report.retired_account_deks, [(id, generation(1))]);
    let live: Vec<KeyGeneration> = {
        let state = store.state().expect("open");
        lock(&state.accounts)[&id].keyring().generations().collect()
    };
    assert_eq!(live, [generation(2)]);
    let recorded = keyring_ops(&store);
    for _ in 0..2 {
        fixture.clock.elapse(RETIREMENT_RETRY_INTERVAL);
        let report = clean(maintain(&fixture, &store, never_rotating()));
        assert!(report.retired_account_deks.is_empty());
    }
    assert_eq!(keyring_ops(&store), recorded);
    fixture.close(store);
}

// Bounds

/// A store of the op log tests on a manual clock at [`AT_UNIX_MS`], with
/// the registry `registry`.
fn open_bounded(
    fixture: &oplog_test_support::Fixture,
    registry: &Arc<crate::Registry>,
) -> (Store, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let store = fixture
        .open_with_intents(
            "bound",
            registry,
            &intent_registry(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .expect("opened");
    (store, clock)
}

fn families() -> Arc<crate::Registry> {
    Arc::new(every_family().build().expect("the families register"))
}

#[test]
fn each_call_truncates_at_most_its_transactions_of_the_op_log() {
    let fixture = oplog_test_support::Fixture::new("maintain-retention-bound");
    let (store, _) = open_bounded(&fixture, &families());
    for number in 0..7 {
        fixture
            .submit(
                &store,
                QUEUE,
                oplog_test_support::one::<Beta>(oplog_test_support::note(
                    DatabaseKind::Queue,
                    &format!("note {number}"),
                )),
            )
            .expect("noted");
    }
    let positions = fixture.positions(&store, QUEUE);
    let snapshot = *positions.last().expect("logged");
    fixture
        .run(store.record_verified_snapshot(QUEUE, oplog_test_support::seq(snapshot)))
        .expect("snapshot recorded");
    let below =
        u64::try_from(positions.iter().filter(|&&seq| seq < snapshot).count()).expect("fits");
    let entries: u64 = 2;
    let bounded = MaintenanceSettings {
        transactions: 1,
        retention_entries: usize::try_from(entries).expect("fits"),
        ..never_rotating()
    };
    let mut calls = 0;
    let mut truncated = 0;
    loop {
        let report = clean(
            fixture
                .run(store.maintain_with(&NoAlerts, bounded))
                .expect("open"),
        );
        assert!(
            report.oplog_truncated <= entries,
            "{}",
            report.oplog_truncated
        );
        if report.oplog_truncated == 0 {
            break;
        }
        truncated += report.oplog_truncated;
        calls += 1;
    }
    assert!(below > entries, "more than one transaction's worth");
    assert_eq!(truncated, below);
    assert_eq!(calls, below.div_ceil(entries));
    assert_eq!(fixture.positions(&store, QUEUE), [snapshot]);
    fixture.close(store);
}

#[test]
fn each_call_prunes_at_most_its_transactions_of_intent_rows() {
    let fixture = oplog_test_support::Fixture::new("maintain-prune-bound");
    let (store, clock) = open_bounded(&fixture, &families());
    fixture.create_account_keys(&store, intent_account(1));
    let flows = ["a", "b", "c"];
    for text in flows {
        let id = IntentId::new(text).expect("an intent id");
        let fan_out = NoteFanOut {
            text: text.to_owned(),
            accounts: vec![intent_account(1)],
            server: false,
            home: false,
        };
        fixture
            .run(store.start_intent::<GlobalNotes>(id.clone(), &fan_out, batch_at(AT_UNIX_MS)))
            .expect("started");
        assert_eq!(
            fixture
                .run(store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &id))
                .expect("ran"),
            IntentRun::Completed
        );
    }
    clock.elapse(INTENT_RETENTION + Duration::from_secs(1));
    let bounded = MaintenanceSettings {
        transactions: 1,
        intent_rows: 1,
        ..never_rotating()
    };
    let mut calls = 0;
    let mut pruned = 0;
    loop {
        // A read is a use: the account stays open, and is pruned each call.
        applied_records(&fixture, &store, 1);
        let report = clean(
            fixture
                .run(store.maintain_with(&NoAlerts, bounded))
                .expect("open"),
        );
        // One completed intent in `global.db` and one applied record in
        // the account, a row of each.
        assert!(report.intents_pruned <= 2, "{}", report.intents_pruned);
        if report.intents_pruned == 0 {
            break;
        }
        pruned += report.intents_pruned;
        calls += 1;
    }
    assert_eq!(pruned, 2 * u64::try_from(flows.len()).expect("fits"));
    assert_eq!(calls, flows.len());
    assert_eq!(applied_records(&fixture, &store, 1), 0);
    fixture.close(store);
}

#[test]
fn each_call_runs_at_most_its_intent_runs_and_goes_round() {
    let fixture = oplog_test_support::Fixture::new("maintain-runs-bound");
    let (store, _) = open_bounded(&fixture, &families());
    // Both flows target an account without keys: they stay open.
    let ids: Vec<IntentId> = ["first", "second"]
        .into_iter()
        .map(|text| {
            let id = IntentId::new(text).expect("an intent id");
            let fan_out = NoteFanOut {
                text: text.to_owned(),
                accounts: vec![intent_account(2)],
                server: false,
                home: false,
            };
            fixture
                .run(store.start_intent::<GlobalNotes>(id.clone(), &fan_out, batch_at(AT_UNIX_MS)))
                .expect("started");
            id
        })
        .collect();
    let one_run = MaintenanceSettings {
        intent_runs: 1,
        ..never_rotating()
    };
    for expected in [&ids[0], &ids[1], &ids[0]] {
        let report = clean(
            fixture
                .run(store.maintain_with(&NoAlerts, one_run))
                .expect("open"),
        );
        let ran: Vec<&IntentId> = report
            .intents
            .failed
            .iter()
            .map(|failed| &failed.id)
            .collect();
        assert_eq!(ran, [expected]);
        assert_eq!(report.intents.completed, 0);
    }
    fixture.close(store);
}

// Account databases the maintenance call reads or opens

/// A consumer of account databases writing to the same account's database.
const ACCOUNT_INDEXER: Consumer = Consumer {
    id: "account-indexer",
    source: DatabaseKind::Account,
    targets: &[DatabaseKind::Account],
};

#[test]
fn reading_an_account_watermark_does_not_keep_the_account_open() {
    let fixture = oplog_test_support::Fixture::new("maintain-watermark-idle");
    let registry = Arc::new(
        every_family()
            .consumer(ACCOUNT_INDEXER)
            .build()
            .expect("the families register"),
    );
    let (store, clock) = open_bounded(&fixture, &registry);
    fixture.create_account(&store);
    let account = oplog_test_support::account();
    fixture
        .submit(
            &store,
            DatabaseName::Account(account),
            oplog_test_support::one::<Beta>(oplog_test_support::note(
                DatabaseKind::Account,
                "a note",
            )),
        )
        .expect("noted");
    let maintain = || {
        clean(
            fixture
                .run(store.maintain_with(&NoAlerts, never_rotating()))
                .expect("open"),
        )
    };
    maintain();
    assert_eq!(store.open_accounts().expect("open"), [account]);
    clock.elapse(crate::ACCOUNT_IDLE_CLOSE);
    assert_eq!(closing(maintain).accounts_closed, [account]);
    assert_eq!(store.open_accounts().expect("open"), []);
    fixture.close(store);
}

#[test]
fn an_account_an_intent_retry_opens_closes_once_idle() {
    let fixture = oplog_test_support::Fixture::new("maintain-retry-idle");
    let (store, clock) = open_bounded(&fixture, &families());
    let first = intent_account(1);
    fixture.create_account_keys(&store, first);
    // The follow-up applies in account 1 and fails in account 2, which has
    // no keys: the intent stays open and every call runs it again.
    let id = IntentId::new("retried").expect("an intent id");
    let fan_out = NoteFanOut {
        text: "retried".to_owned(),
        accounts: vec![first, intent_account(2)],
        server: false,
        home: false,
    };
    fixture
        .run(store.start_intent::<GlobalNotes>(id.clone(), &fan_out, batch_at(AT_UNIX_MS)))
        .expect("started");
    assert!(
        fixture
            .run(store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &id))
            .is_err()
    );
    let maintain = || {
        clean(
            fixture
                .run(store.maintain_with(&NoAlerts, never_rotating()))
                .expect("open"),
        )
    };

    store.wait_released(first);
    clock.elapse(crate::ACCOUNT_IDLE_CLOSE);
    let report = closing(maintain);
    assert_eq!(report.intents.failed.len(), 1);
    assert_eq!(report.accounts_closed, [first], "the retry is no use");
    // The next retry opens it again, and it stays open until idle.
    let report = maintain();
    assert_eq!(report.intents.failed.len(), 1);
    assert_eq!(store.open_accounts().expect("open"), [first]);
    store.wait_released(first);
    clock.elapse(crate::ACCOUNT_IDLE_CLOSE);
    assert_eq!(closing(maintain).accounts_closed, [first]);
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    fixture.close(store);
}

// The wall-clock mark

/// A store of the intent tests on `clock`, account 1 with keys, and a
/// flow started with the clock at `at` (then set back to where it was)
/// that applies in account 1 and stays open on account 2, which has no
/// keys, run once.
fn open_flow_store(
    fixture: &oplog_test_support::Fixture,
    clock: &Arc<ManualClock>,
    at: i64,
) -> (Store, IntentId) {
    let store = fixture
        .open_with_intents(
            "clock",
            &families(),
            &intent_registry(),
            Arc::clone(clock) as Arc<dyn Clock>,
        )
        .expect("opened");
    fixture.create_account_keys(&store, intent_account(1));
    let id = IntentId::new("flow").expect("an intent id");
    let fan_out = NoteFanOut {
        text: "flow".to_owned(),
        accounts: vec![intent_account(1), intent_account(2)],
        server: false,
        home: false,
    };
    let before = clock.now_unix_ms();
    clock.set(at);
    fixture
        .run(store.start_intent::<GlobalNotes>(id.clone(), &fan_out, batch_at(at)))
        .expect("started");
    clock.set(before);
    assert!(
        fixture
            .run(store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &id))
            .is_err()
    );
    assert_eq!(account_notes(fixture, &store, 1), 1);
    assert_eq!(applied_records(fixture, &store, 1), 1);
    (store, id)
}

fn batch_at(unix_ms: i64) -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::System, unix_ms)
}

fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).expect("fits")
}

#[test]
fn a_clock_jump_beyond_the_time_passed_is_not_recorded_and_is_reported() {
    let fixture = oplog_test_support::Fixture::new("maintain-clock-jump");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let (store, _) = open_flow_store(&fixture, &clock, AT_UNIX_MS);
    let maintain = || {
        clean(
            fixture
                .run(store.maintain_with(&NoAlerts, never_rotating()))
                .expect("open"),
        )
    };
    let report = maintain();
    assert_eq!(report.wall_clock_high_water_unix_ms, Some(AT_UNIX_MS));
    assert_eq!(report.wall_clock_anomaly, None);

    // Far ahead, with no time passed by the monotonic clock.
    let far = AT_UNIX_MS + millis(INTENT_APPLIED_RETENTION + Duration::from_secs(86_400));
    clock.set(far);
    let report = maintain();
    assert_eq!(
        report.wall_clock_anomaly,
        Some(WallClockAnomaly {
            recorded_unix_ms: AT_UNIX_MS,
            clock_unix_ms: far,
            allowed_unix_ms: AT_UNIX_MS + millis(WALL_CLOCK_STEP_TOLERANCE),
        })
    );
    assert!(!report.failed(MaintenanceStep::WallClock));
    assert_eq!(report.wall_clock_high_water_unix_ms, Some(AT_UNIX_MS));
    assert_eq!(applied_records(&fixture, &store, 1), 1, "nothing pruned");

    // Back: the mark follows the time passed, and the flow applies
    // nothing twice.
    let back = AT_UNIX_MS + 60_000;
    clock.set(back);
    let report = maintain();
    assert_eq!(report.wall_clock_anomaly, None);
    assert_eq!(report.wall_clock_high_water_unix_ms, Some(back));
    assert_eq!(report.intents.failed.len(), 1);
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    fixture.close(store);
}

/// The time to delete by after each jump of the clock, with a round of maintenance
/// every ten minutes.
#[test]
fn the_mark_follows_a_clock_that_keeps_its_new_time() {
    const HOUR: Duration = Duration::from_secs(60 * 60);
    let day = 24 * HOUR;
    let fixture = oplog_test_support::Fixture::new("maintain-clock-held");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let (store, _) = open_flow_store(&fixture, &clock, AT_UNIX_MS);
    let maintain = || {
        let report = fixture.run(store.maintain_with(&NoAlerts, never_rotating()));
        clean(report.expect("open"))
    };
    // How far the time to delete by is behind the clock after a round.
    let behind = |report: &MaintenanceReport| {
        let left = clock.now_unix_ms() - store.prune_time_unix_ms().expect("open");
        assert!(left == 0 || report.wall_clock_anomaly.is_some());
        left
    };
    let step = Duration::from_secs(600);
    let steps = u32::try_from(WALL_CLOCK_JUMP_HELD.as_secs() / step.as_secs()).expect("few");
    let suspend = |time: Duration| clock.set(clock.now_unix_ms() + millis(time));
    assert_eq!(behind(&maintain()), 0);

    // It stands until the hour is over, then has all of it.
    suspend(day);
    for round in 0..steps {
        let expected = millis(day + step * round);
        assert_eq!(behind(&maintain()), expected, "{round}");
        clock.elapse(step);
    }
    assert_eq!(behind(&maintain()), 0);

    // A second jump begins the hour again.
    suspend(2 * HOUR);
    maintain();
    clock.elapse(WALL_CLOCK_JUMP_HELD - step);
    suspend(2 * HOUR);
    assert!(behind(&maintain()) > 0);
    clock.elapse(step);
    assert!(behind(&maintain()) > 0);
    clock.elapse(WALL_CLOCK_JUMP_HELD - step);
    assert_eq!(behind(&maintain()), 0);

    // One that was wrong for less than that leaves nothing behind.
    for _ in 0..3 {
        suspend(day);
        assert!(behind(&maintain()) >= millis(day));
        clock.elapse(WALL_CLOCK_JUMP_HELD - step);
        clock.set(clock.now_unix_ms() - millis(day));
        assert_eq!(behind(&maintain()), 0);
        clock.elapse(step);
    }

    // Nor does one that went back behind the mark in between.
    maintain();
    suspend(day);
    assert!(behind(&maintain()) >= millis(day));
    clock.elapse(WALL_CLOCK_JUMP_HELD - step);
    clock.set(clock.now_unix_ms() - 2 * millis(day));
    maintain();
    clock.elapse(step);
    suspend(2 * day);
    assert!(behind(&maintain()) >= millis(day));
    clock.set(clock.now_unix_ms() - millis(day));
    assert_eq!(behind(&maintain()), 0);

    // It goes a day at once, and all the way.
    maintain();
    suspend(3 * WALL_CLOCK_JUMP_FOLLOWED + day / 2);
    let mut left = behind(&maintain());
    for _ in 0..3 {
        clock.elapse(WALL_CLOCK_JUMP_HELD);
        let now = behind(&maintain());
        let followed = left + millis(WALL_CLOCK_JUMP_HELD) - now;
        assert_eq!(followed, millis(WALL_CLOCK_JUMP_FOLLOWED));
        left = now;
    }
    clock.elapse(WALL_CLOCK_JUMP_HELD);
    assert_eq!(behind(&maintain()), 0);

    // A clock that is set back dates rows before the mark: they go by it.
    let back = clock.now_unix_ms() - millis(day);
    clock.set(back);
    maintain();
    assert_eq!(store.prune_time_unix_ms().expect("open"), back);
    fixture.close(store);
}

#[test]
fn an_operator_reset_records_the_clock_as_the_mark() {
    let fixture = oplog_test_support::Fixture::new("maintain-clock-reset");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let open = || {
        fixture
            .open_with_intents(
                "reset",
                &families(),
                &intent_registry(),
                Arc::clone(&clock) as Arc<dyn Clock>,
            )
            .expect("opened")
    };
    let store = open();
    let maintain = |store: &Store| {
        clean(
            fixture
                .run(store.maintain_with(&NoAlerts, never_rotating()))
                .expect("open"),
        )
    };
    assert_eq!(
        maintain(&store).wall_clock_high_water_unix_ms,
        Some(AT_UNIX_MS)
    );
    // A clock set back does not set back the time of the store.
    clock.set(AT_UNIX_MS - 60_000);
    assert_eq!(store.wall_time_unix_ms().expect("open"), AT_UNIX_MS);
    let reset = |store: &Store| {
        let standing = store.wall_clock_standing().expect("open");
        assert_eq!(
            fixture.run(store.reset_wall_clock()).expect("reset"),
            standing
        );
        standing
    };
    // A clock that is too far ahead itself is not taken for right.
    clock.set(AT_UNIX_MS + 40 * DAY_MS);
    let anomaly = maintain(&store).wall_clock_anomaly.expect("too far");
    assert_eq!(reset(&store), WallClockStanding::Ahead(anomaly));
    let still = store.wall_clock_standing().expect("open");
    assert_eq!(still, WallClockStanding::Ahead(anomaly));
    // Nor is there anything to do for a mark that follows.
    clock.set(AT_UNIX_MS);
    clock.elapse(Duration::from_secs(60));
    let clock_unix_ms = clock.now_unix_ms();
    assert_eq!(reset(&store), WallClockStanding::Followed { clock_unix_ms });
    assert_eq!(store.wall_time_unix_ms().expect("open"), clock_unix_ms);
    clock.set(AT_UNIX_MS - 1);
    assert_eq!(store.wall_time_unix_ms().expect("open"), AT_UNIX_MS);

    // A mark that is ahead of the clock is set back to it, durably.
    let corrected = AT_UNIX_MS - 2 * DAY_MS;
    clock.set(corrected);
    let behind = WallClockStanding::Behind {
        recorded_unix_ms: AT_UNIX_MS,
        clock_unix_ms: corrected,
    };
    assert_eq!(reset(&store), behind);
    assert_eq!(store.wall_time_unix_ms().expect("open"), corrected);
    let followed = WallClockStanding::Followed {
        clock_unix_ms: corrected,
    };
    assert_eq!(reset(&store), followed);
    // The next raises are measured from it.
    clock.set(corrected + DAY_MS);
    assert!(maintain(&store).wall_clock_anomaly.is_some());
    clock.set(corrected);
    assert_eq!(
        maintain(&store).wall_clock_high_water_unix_ms,
        Some(corrected)
    );
    fixture.close(store);
    let store = open();
    assert_eq!(
        maintain(&store).wall_clock_high_water_unix_ms,
        Some(corrected)
    );
    fixture.close(store);
}

#[test]
fn applied_records_of_a_flow_started_ahead_outlive_its_run_window() {
    let fixture = oplog_test_support::Fixture::new("maintain-clock-dated");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let ahead = AT_UNIX_MS + millis(Duration::from_secs(40 * 86_400));
    let (store, id) = open_flow_store(&fixture, &clock, ahead);
    let record = fixture
        .run(store.intent(IntentKind::TEST_GLOBAL_NOTES, &id))
        .expect("read")
        .expect("recorded");
    assert_eq!(record.created_at_unix_ms, ahead);
    let maintain = || {
        clean(
            fixture
                .run(store.maintain_with(&NoAlerts, never_rotating()))
                .expect("open"),
        )
    };
    // Applied with the clock back, the record is dated by the creation of
    // its intent: past the retention by the time of application, it is
    // kept while the flow may still run.
    let applied_at = AT_UNIX_MS;
    let within_window = Duration::from_secs(65 * 86_400);
    let then = clock.now_unix_ms() + millis(within_window);
    assert!(then > applied_at + millis(INTENT_APPLIED_RETENTION));
    assert!(then < ahead + millis(INTENT_RUN_WINDOW));
    clock.elapse(within_window);
    let report = maintain();
    assert_eq!(applied_records(&fixture, &store, 1), 1);
    assert!(matches!(
        &report.intents.failed[..],
        [failed] if matches!(failed.failure, IntentFailure::FollowUp { .. })
    ));
    assert_eq!(account_notes(&fixture, &store, 1), 1);

    // Past the retention from its creation, the record goes, and the flow
    // is past its run window by then.
    clock.elapse(Duration::from_secs(36 * 86_400));
    let report = maintain();
    assert_eq!(applied_records(&fixture, &store, 1), 0);
    assert!(matches!(
        &report.intents.failed[..],
        [failed] if matches!(failed.failure, IntentFailure::Expired { created_at_unix_ms } if created_at_unix_ms == ahead)
    ));
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    fixture.close(store);
}

#[test]
fn a_clock_run_ahead_while_global_db_refuses_writes_prunes_nothing_and_runs_nothing_twice() {
    let fixture = oplog_test_support::Fixture::new("maintain-clock-stopped");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let (store, id) = open_flow_store(&fixture, &clock, AT_UNIX_MS);
    let state = Arc::clone(store.state().expect("open"));
    state.global.stop_writes("forced".to_owned());
    clock.elapse(INTENT_APPLIED_RETENTION + Duration::from_secs(86_400));
    let report = fixture
        .run(store.maintain_with(&NoAlerts, never_rotating()))
        .expect("open");
    assert!(
        report.failed(MaintenanceStep::WallClock),
        "{:?}",
        report.failures
    );
    assert_eq!(applied_records(&fixture, &store, 1), 1, "nothing pruned");
    drop(state);

    // Restarted with the clock set back: the flow is inside its run window
    // by the clock and the mark, and runs again; account 1 keeps its one
    // note, its record being there.
    drop(store);
    clock.set(AT_UNIX_MS + 60 * 60 * 1000);
    let store = (0..5000)
        .find_map(|_| {
            match fixture.open_with_intents(
                "clock",
                &families(),
                &intent_registry(),
                Arc::clone(&clock) as Arc<dyn Clock>,
            ) {
                Err(StoreError::Locked { .. }) => {
                    std::thread::sleep(Duration::from_millis(1));
                    None
                }
                opened => Some(opened.expect("reopened")),
            }
        })
        .expect("the lock of the dropped store was released");
    assert!(matches!(
        &store.intent_sweep().failed[..],
        [failed] if matches!(failed.failure, IntentFailure::FollowUp { .. })
    ));
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    fixture.create_account_keys(&store, intent_account(2));
    assert_eq!(
        fixture
            .run(store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &id))
            .expect("ran"),
        IntentRun::Completed
    );
    assert_eq!(account_notes(&fixture, &store, 1), 1);
    assert_eq!(account_notes(&fixture, &store, 2), 1);
    fixture.close(store);
}
