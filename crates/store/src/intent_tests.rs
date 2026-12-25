//! Cross-store flows through registered intents (AD-27): the registry, the
//! start, follow-ups applied once, the startup sweep, its scope, handler
//! failures, expiry, pruning and replay, with the note fan-out test
//! handlers.

use std::future::Future;
use std::num::NonZeroU64;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;

use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::{
    INTENT_APPLIED_RETENTION, INTENT_ID_MAX_BYTES, INTENT_RETENTION, INTENT_ROWS_PER_TRANSACTION,
    INTENT_RUN_WINDOW, INTENT_SWEEP_FAILURES_REPORTED, WALL_CLOCK_RECORD_INTERVAL,
};
use tabellarius_types::{Clock, ManualClock};

use crate::intents::{
    APPLIED_INTENTS_TABLE, DuplicateIntentTarget, INTENTS_TABLE, IntentFailed, IntentFailure,
    IntentHandler, IntentHome, IntentId, IntentIdError, IntentRecord, IntentRegistry,
    IntentRegistryError, IntentRun, IntentStart, IntentStep,
};
use crate::oplog_test_support::{AT_UNIX_MS, Fixture, GLOBAL, QUEUE, every_family, note};
use crate::ops::{DatabaseKind, StorageEffect};
use crate::registry::Registry;
use crate::test_families::{
    Alpha, AlphaOp, Beta, FlakyNotes, GlobalNotes, NoteFanOut, NoteFanOutError, QueueNotes,
    RejectWidget,
};
use crate::{Batch, DatabaseName, Store, StoreError};

fn registry() -> Arc<Registry> {
    Arc::new(every_family().build().expect("the families register"))
}

/// Every test handler, `flaky` for [`FlakyNotes`].
fn intents(flaky: FlakyNotes) -> Arc<IntentRegistry> {
    Arc::new(
        IntentRegistry::builder()
            .handler(GlobalNotes)
            .handler(QueueNotes)
            .handler(flaky)
            .build()
            .expect("one handler per kind"),
    )
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("account numbers start at 1"))
}

fn id(text: &str) -> IntentId {
    IntentId::new(text).expect("a valid intent id")
}

fn fan_out(text: &str, accounts: &[u64], server: bool) -> NoteFanOut {
    NoteFanOut {
        text: text.to_owned(),
        accounts: accounts.iter().map(|&number| account(number)).collect(),
        server,
        home: false,
    }
}

/// A batch made by the system at `at_unix_ms`.
fn batch_at(at_unix_ms: i64) -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::System, at_unix_ms)
}

/// A batch at `at_unix_ms` adding the note `text` to `home`.
fn noted(home: IntentHome, text: &str, at_unix_ms: i64) -> Batch {
    let mut batch = batch_at(at_unix_ms);
    batch.push::<Beta>(note(home.database().kind(), text));
    batch
}

/// An open store and the manual clock it reads.
struct Opened {
    store: Store,
    clock: Arc<ManualClock>,
}

/// `clock` as the store reads it.
fn dyn_clock(clock: &Arc<ManualClock>) -> Arc<dyn Clock> {
    Arc::clone(clock) as Arc<dyn Clock>
}

/// Opens the data directory `label` of `fixture` with every test handler,
/// `flaky` among them, and `clock`.
fn open(fixture: &Fixture, label: &str, flaky: FlakyNotes, clock: &Arc<ManualClock>) -> Store {
    fixture
        .open_with_intents(label, &registry(), &intents(flaky), dyn_clock(clock))
        .expect("opened")
}

/// A new data directory `label` of `fixture`, opened with every test
/// handler and a manual clock at [`AT_UNIX_MS`], holding the keys of
/// accounts 1 to `accounts`.
fn fresh(fixture: &Fixture, label: &str, accounts: u64) -> Opened {
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let store = open(fixture, label, FlakyNotes::default(), &clock);
    for number in 1..=accounts {
        fixture.create_account_keys(&store, account(number));
    }
    Opened { store, clock }
}

fn note_table(name: DatabaseName) -> &'static str {
    match name {
        DatabaseName::Global => "beta_notes",
        DatabaseName::Queue => "beta_queue_notes",
        DatabaseName::Account(_) => "beta_account_notes",
        DatabaseName::Shadow => panic!("no note is in the sample"),
    }
}

/// The notes `text` of `name`.
fn notes(fixture: &Fixture, store: &Store, name: DatabaseName, text: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {} WHERE text = ?1", note_table(name));
    let text = text.to_owned();
    fixture
        .run(store.read(name, move |connection| {
            connection.query_row(&sql, [text], |row| row.get(0))
        }))
        .expect("counted")
}

/// The notes of an account database, oldest first.
fn account_notes(fixture: &Fixture, store: &Store, number: u64) -> Vec<String> {
    fixture
        .run(
            store.read(DatabaseName::Account(account(number)), |connection| {
                connection
                    .prepare("SELECT text FROM beta_account_notes ORDER BY rowid")?
                    .query_map([], |row| row.get(0))?
                    .collect()
            }),
        )
        .expect("read")
}

/// The applied records of `name`, as intent id and ordinal, by ordinal.
fn applied(fixture: &Fixture, store: &Store, name: DatabaseName) -> Vec<(String, i64)> {
    fixture
        .run(store.read(name, |connection| {
            connection
                .prepare("SELECT id, ordinal FROM store_applied_intents ORDER BY ordinal")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        }))
        .expect("read")
}

/// The ordinal of intent `text` in `home`.
fn ordinal(fixture: &Fixture, store: &Store, home: IntentHome, text: &str) -> i64 {
    let text = text.to_owned();
    fixture
        .run(store.read(home.database(), move |connection| {
            connection.query_row(
                "SELECT ordinal FROM store_intents WHERE id = ?1",
                [text],
                |row| row.get(0),
            )
        }))
        .expect("recorded")
}

fn start<H: IntentHandler<Payload = NoteFanOut>>(
    fixture: &Fixture,
    store: &Store,
    text: &str,
    fan_out: &NoteFanOut,
    batch: Batch,
) -> IntentStart {
    fixture
        .run(store.start_intent::<H>(id(text), fan_out, batch))
        .expect("started")
}

fn record(fixture: &Fixture, store: &Store, kind: IntentKind, text: &str) -> Option<IntentRecord> {
    fixture.run(store.intent(kind, &id(text))).expect("read")
}

fn run(
    fixture: &Fixture,
    store: &Store,
    kind: IntentKind,
    text: &str,
) -> Result<IntentRun, StoreError> {
    fixture.run(store.run_intent(kind, &id(text)))
}

/// The failure of a run that must leave its intent open.
fn failed_run(fixture: &Fixture, store: &Store, kind: IntentKind, text: &str) -> IntentFailed {
    match run(fixture, store, kind, text) {
        Err(StoreError::IntentFailed(failed)) => *failed,
        other => panic!("intent {text} stays open: {other:?}"),
    }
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

/// A handler of [`GlobalNotes`]'s kind that is not [`GlobalNotes`].
struct Impostor;

impl IntentHandler for Impostor {
    const KIND: IntentKind = IntentKind::TEST_GLOBAL_NOTES;
    const HOME: IntentHome = IntentHome::Global;
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Global;

    type Payload = NoteFanOut;
    type Error = NoteFanOutError;

    fn targets(&self, _: &NoteFanOut) -> Result<Vec<DatabaseName>, NoteFanOutError> {
        Ok(Vec::new())
    }

    fn follow_up(
        &self,
        _: &NoteFanOut,
        _: DatabaseName,
        _: &mut Batch,
    ) -> Result<(), NoteFanOutError> {
        Ok(())
    }
}

#[test]
fn the_registry_refuses_a_kind_with_two_handlers_and_names_a_kind_without_one() {
    let twice = IntentRegistry::builder()
        .handler(GlobalNotes)
        .handler(QueueNotes)
        .handler(GlobalNotes)
        .build();
    assert!(matches!(
        twice,
        Err(IntentRegistryError::DuplicateHandler { kind }) if kind == IntentKind::TEST_GLOBAL_NOTES
    ));

    let partial = IntentRegistry::builder()
        .handler(GlobalNotes)
        .handler(QueueNotes)
        .build()
        .expect("one handler per kind");
    assert_eq!(
        partial.require(IntentKind::TEST_KINDS),
        Err(IntentRegistryError::MissingHandler {
            kind: IntentKind::TEST_FLAKY_NOTES
        })
    );
    let complete = intents(FlakyNotes::default());
    assert_eq!(complete.require(IntentKind::TEST_KINDS), Ok(()));
    assert_eq!(
        complete.home(IntentKind::TEST_QUEUE_NOTES),
        Some(IntentHome::Queue)
    );
    assert_eq!(
        complete.authoritative(IntentKind::TEST_GLOBAL_NOTES),
        Some(DatabaseKind::Global)
    );
    assert_eq!(
        IntentRegistry::empty().home(IntentKind::TEST_GLOBAL_NOTES),
        None
    );
}

#[test]
fn intent_ids_are_bounded_printable_ascii() {
    let longest = "i".repeat(INTENT_ID_MAX_BYTES);
    assert_eq!(id(&longest).as_str(), longest);
    assert_eq!(id("a flow ~1").as_str(), "a flow ~1");
    assert_eq!(IntentId::new(""), Err(IntentIdError::Empty));
    assert_eq!(
        IntentId::new(format!("{longest}i")),
        Err(IntentIdError::TooLong {
            length: INTENT_ID_MAX_BYTES + 1
        })
    );
    for refused in ["a\nb", "a\u{7f}", "caf\u{e9}", "a\u{2028}b"] {
        assert_eq!(
            IntentId::new(refused),
            Err(IntentIdError::NotPrintableAscii),
            "{refused:?}"
        );
    }
}

#[test]
fn a_start_commits_its_ops_and_its_intent_together_and_a_second_start_is_a_no_op() {
    let fixture = Fixture::new("intent-start");
    let Opened { store, clock } = fresh(&fixture, "start", 1);
    let flow = fan_out("flow", &[1], true);

    let started = start::<GlobalNotes>(
        &fixture,
        &store,
        "flow",
        &flow,
        noted(IntentHome::Global, "start", AT_UNIX_MS),
    );
    assert!(matches!(started, IntentStart::Started(committed) if committed.len() == 1));
    assert_eq!(notes(&fixture, &store, GLOBAL, "start"), 1);
    let created = IntentRecord {
        created_at_unix_ms: AT_UNIX_MS,
        completed_at_unix_ms: None,
    };
    assert_eq!(
        record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow"),
        Some(created)
    );

    let again = start::<GlobalNotes>(
        &fixture,
        &store,
        "flow",
        &flow,
        noted(IntentHome::Global, "start", AT_UNIX_MS + 1),
    );
    assert!(matches!(again, IntentStart::Existing(record) if record == created));
    assert_eq!(notes(&fixture, &store, GLOBAL, "start"), 1);

    // The same id with another payload is refused, nothing written.
    let other = fixture.run(store.start_intent::<GlobalNotes>(
        id("flow"),
        &fan_out("flow", &[1], false),
        noted(IntentHome::Global, "start", AT_UNIX_MS),
    ));
    assert!(matches!(
        other,
        Err(StoreError::IntentPayloadMismatch { home: IntentHome::Global, kind, id: refused })
            if kind == IntentKind::TEST_GLOBAL_NOTES && refused == id("flow")
    ));
    assert_eq!(notes(&fixture, &store, GLOBAL, "start"), 1);

    // A batch that fails takes its intent with it.
    let mut failing = noted(IntentHome::Global, "failed start", AT_UNIX_MS);
    failing.push::<Alpha>(AlphaOp::RejectWidget(RejectWidget {
        reason: "the flow's first op fails".to_owned(),
    }));
    let refused = fixture.run(store.start_intent::<GlobalNotes>(id("failed"), &flow, failing));
    assert!(matches!(refused, Err(StoreError::OpFailed { .. })));
    assert_eq!(
        record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "failed"),
        None
    );
    assert_eq!(fixture.count(&store, GLOBAL, INTENTS_TABLE), 1);

    // A flow may start with its intent alone, and such a batch grows
    // storage.
    let mut intent_only = batch_at(AT_UNIX_MS);
    intent_only.intent = Some(IntentStep::Start {
        home: IntentHome::Queue,
        kind: IntentKind::TEST_QUEUE_NOTES,
        id: id("sized"),
        payload: Vec::new(),
        clock: dyn_clock(&clock),
    });
    assert_eq!(
        store.storage_effect(QUEUE, &intent_only).expect("sized"),
        StorageEffect::Grows
    );
    let alone = start::<QueueNotes>(&fixture, &store, "alone", &flow, batch_at(AT_UNIX_MS));
    assert!(matches!(alone, IntentStart::Started(committed) if committed.is_empty()));
    assert_eq!(fixture.count(&store, QUEUE, INTENTS_TABLE), 1);

    // Nothing ran a follow-up.
    assert_eq!(fixture.count(&store, QUEUE, "beta_queue_notes"), 0);

    // Both are open, in their two homes, until they complete.
    assert_eq!(fixture.run(store.open_intents()).expect("counted"), 2);
    run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow").expect("completed");
    assert_eq!(fixture.run(store.open_intents()).expect("counted"), 1);
    fixture.close(store);
}

#[test]
fn an_intent_is_dated_by_the_store_clock_whatever_the_time_of_its_batch() {
    let fixture = Fixture::new("intent-time");
    let Opened { store, clock } = fresh(&fixture, "time", 1);
    let year = 365 * 24 * 60 * 60 * 1000;
    start::<GlobalNotes>(
        &fixture,
        &store,
        "backdated",
        &fan_out("backdated", &[1], false),
        batch_at(AT_UNIX_MS - year),
    );
    start::<GlobalNotes>(
        &fixture,
        &store,
        "future",
        &fan_out("future", &[1], false),
        batch_at(AT_UNIX_MS + year),
    );
    for text in ["backdated", "future"] {
        assert_eq!(
            record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, text),
            Some(IntentRecord {
                created_at_unix_ms: AT_UNIX_MS,
                completed_at_unix_ms: None,
            }),
            "{text}"
        );
    }

    // A backdated batch does not make its flow expired.
    assert_eq!(
        run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "backdated").expect("ran"),
        IntentRun::Completed
    );
    // A future-dated one does not keep its flow from expiring.
    clock.elapse(INTENT_RUN_WINDOW);
    clock.advance(1);
    let failed = failed_run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "future");
    assert!(matches!(
        failed.failure,
        IntentFailure::Expired {
            created_at_unix_ms: AT_UNIX_MS
        }
    ));
    // The applied record is dated by the store's clock too.
    let recorded_at: i64 = fixture
        .run(store.read(DatabaseName::Account(account(1)), |connection| {
            connection.query_row("SELECT recorded_at FROM store_applied_intents", [], |row| {
                row.get(0)
            })
        }))
        .expect("one record");
    assert_eq!(recorded_at, AT_UNIX_MS);
    fixture.close(store);
}

#[test]
fn a_kind_without_a_handler_is_refused_at_the_start_and_by_name() {
    let fixture = Fixture::new("intent-no-handler");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT_UNIX_MS));
    let only_global = Arc::new(
        IntentRegistry::builder()
            .handler(GlobalNotes)
            .build()
            .expect("one handler"),
    );
    let store = fixture
        .open_with_intents("no-handler", &registry(), &only_global, clock)
        .expect("opened");
    let refused = fixture.run(store.start_intent::<QueueNotes>(
        id("flow"),
        &fan_out("flow", &[], true),
        noted(IntentHome::Queue, "start", AT_UNIX_MS),
    ));
    assert!(matches!(
        refused,
        Err(StoreError::NoIntentHandler { home: IntentHome::Queue, code })
            if code == IntentKind::TEST_QUEUE_NOTES.code()
    ));
    assert_eq!(fixture.count(&store, QUEUE, "beta_queue_notes"), 0);
    for refused in [
        run(&fixture, &store, IntentKind::TEST_QUEUE_NOTES, "flow").map(|_| ()),
        fixture
            .run(store.intent(IntentKind::TEST_QUEUE_NOTES, &id("flow")))
            .map(|_| ()),
    ] {
        assert!(matches!(
            refused,
            Err(StoreError::UnregisteredIntentKind { kind }) if kind == IntentKind::TEST_QUEUE_NOTES
        ));
    }
    fixture.close(store);
}

#[test]
fn a_start_naming_another_handler_of_a_registered_kind_is_refused() {
    let fixture = Fixture::new("intent-impostor");
    let Opened { store, .. } = fresh(&fixture, "impostor", 0);
    let refused = fixture.run(store.start_intent::<Impostor>(
        id("flow"),
        &fan_out("flow", &[], false),
        noted(IntentHome::Global, "start", AT_UNIX_MS),
    ));
    assert!(matches!(
        refused,
        Err(StoreError::IntentHandlerMismatch { kind }) if kind == IntentKind::TEST_GLOBAL_NOTES
    ));
    assert_eq!(notes(&fixture, &store, GLOBAL, "start"), 0);
    assert_eq!(fixture.count(&store, GLOBAL, INTENTS_TABLE), 0);
    fixture.close(store);
}

#[test]
fn run_and_lookup_of_an_unknown_intent_find_nothing() {
    let fixture = Fixture::new("intent-unknown");
    let Opened { store, .. } = fresh(&fixture, "unknown", 0);
    assert!(matches!(
        run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "never"),
        Err(StoreError::IntentNotFound { home: IntentHome::Global, kind, id: missing })
            if kind == IntentKind::TEST_GLOBAL_NOTES && missing == id("never")
    ));
    assert_eq!(
        record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "never"),
        None
    );
    fixture.close(store);
}

#[test]
fn a_follow_up_applied_twice_takes_effect_once() {
    let fixture = Fixture::new("intent-twice");
    let Opened { store, clock } = fresh(&fixture, "twice", 2);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "flow",
        &fan_out("flow", &[1, 2], true),
        batch_at(AT_UNIX_MS),
    );
    let ran = run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow");
    assert_eq!(ran.expect("completed"), IntentRun::Completed);
    let targets = [
        DatabaseName::Account(account(1)),
        DatabaseName::Account(account(2)),
        QUEUE,
    ];
    for target in targets {
        assert_eq!(notes(&fixture, &store, target, "flow"), 1, "{target}");
        assert_eq!(
            fixture.count(&store, target, APPLIED_INTENTS_TABLE),
            1,
            "{target}"
        );
    }
    let completed =
        record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow").expect("recorded");
    assert_eq!(completed.completed_at_unix_ms, Some(AT_UNIX_MS));

    let again = run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow");
    assert_eq!(again.expect("ran"), IntentRun::AlreadyCompleted);

    // The same follow-up submitted again is refused whole.
    let mut repeated = batch_at(AT_UNIX_MS);
    repeated.push::<Beta>(note(DatabaseKind::Queue, "flow"));
    repeated.intent = Some(IntentStep::Apply {
        home: IntentHome::Global,
        kind: IntentKind::TEST_GLOBAL_NOTES,
        id: id("flow"),
        ordinal: ordinal(&fixture, &store, IntentHome::Global, "flow"),
        created_at: AT_UNIX_MS,
        clock: dyn_clock(&clock),
        prune_at: AT_UNIX_MS,
    });
    let refused = fixture.submit(&store, QUEUE, repeated);
    assert!(matches!(
        refused,
        Err(StoreError::IntentAppliedAlready { target, .. }) if target == QUEUE
    ));
    for target in targets {
        assert_eq!(notes(&fixture, &store, target, "flow"), 1, "{target}");
    }
    fixture.close(store);
}

#[test]
fn two_runs_of_one_intent_at_once_apply_each_follow_up_once() {
    let fixture = Fixture::new("intent-concurrent");
    let Opened { store, .. } = fresh(&fixture, "concurrent", 2);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "flow",
        &fan_out("flow", &[1, 2], true),
        batch_at(AT_UNIX_MS),
    );
    let flow = id("flow");
    let (first, second) = fixture.run(both(
        store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &flow),
        store.run_intent(IntentKind::TEST_GLOBAL_NOTES, &flow),
    ));
    for ran in [first, second] {
        assert!(
            matches!(ran, Ok(IntentRun::Completed | IntentRun::AlreadyCompleted)),
            "{ran:?}"
        );
    }
    for target in [
        DatabaseName::Account(account(1)),
        DatabaseName::Account(account(2)),
        QUEUE,
    ] {
        assert_eq!(notes(&fixture, &store, target, "flow"), 1, "{target}");
    }
    fixture.close(store);
}

#[test]
fn a_follow_up_may_target_the_home_of_its_flow() {
    let fixture = Fixture::new("intent-home");
    let Opened { store, .. } = fresh(&fixture, "home", 0);
    let mut flow = fan_out("home", &[], false);
    flow.home = true;
    start::<GlobalNotes>(&fixture, &store, "home", &flow, batch_at(AT_UNIX_MS));
    assert_eq!(notes(&fixture, &store, GLOBAL, "home"), 0);
    let ran = run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "home");
    assert_eq!(ran.expect("completed"), IntentRun::Completed);
    assert_eq!(notes(&fixture, &store, GLOBAL, "home"), 1);
    assert_eq!(
        applied(&fixture, &store, GLOBAL),
        [(
            "home".to_owned(),
            ordinal(&fixture, &store, IntentHome::Global, "home")
        )]
    );
    fixture.close(store);
}

#[test]
fn a_target_given_twice_fails_the_run_before_any_follow_up() {
    let fixture = Fixture::new("intent-duplicate");
    let Opened { store, .. } = fresh(&fixture, "duplicate", 2);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "twice",
        &fan_out("twice", &[2, 1, 2], false),
        batch_at(AT_UNIX_MS),
    );
    let failed = failed_run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "twice");
    let IntentFailure::Handler(source) = &failed.failure else {
        panic!("the handler's targets are refused: {failed}");
    };
    assert_eq!(
        source.downcast_ref::<DuplicateIntentTarget>(),
        Some(&DuplicateIntentTarget {
            target: DatabaseName::Account(account(2))
        })
    );
    for number in [1, 2] {
        assert_eq!(
            account_notes(&fixture, &store, number),
            Vec::<String>::new()
        );
    }
    fixture.close(store);
}

#[test]
fn an_intent_whose_payload_does_not_decode_stays_open() {
    let fixture = Fixture::new("intent-garbled");
    let Opened { store, clock } = fresh(&fixture, "garbled", 0);
    let mut garbled = batch_at(AT_UNIX_MS);
    garbled.intent = Some(IntentStep::Start {
        home: IntentHome::Global,
        kind: IntentKind::TEST_GLOBAL_NOTES,
        id: id("garbled"),
        // An unfinished varint: no string length decodes from it.
        payload: vec![0x80],
        clock: dyn_clock(&clock),
    });
    fixture
        .submit(&store, GLOBAL, garbled)
        .expect("an intent alone");
    let failed = failed_run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "garbled");
    assert!(
        matches!(failed.failure, IntentFailure::Record(_)),
        "{failed}"
    );
    let open = record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "garbled");
    assert_eq!(open.expect("recorded").completed_at_unix_ms, None);
    fixture.close(store);
}

#[test]
fn a_failed_completion_leaves_the_intent_open_and_a_rerun_applies_nothing_again() {
    let fixture = Fixture::new("intent-completion");
    let Opened { store, .. } = fresh(&fixture, "completion", 1);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "flow",
        &fan_out("flow", &[1], false),
        batch_at(AT_UNIX_MS),
    );
    let global = fixture.run(store.database(GLOBAL)).expect("open");
    global.stop_writes("the test stops the home's writes".to_owned());
    let failed = failed_run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow");
    assert!(
        matches!(
            &failed.failure,
            IntentFailure::Completion(source) if matches!(**source, StoreError::WritesStopped { .. })
        ),
        "{failed}"
    );
    assert_eq!(account_notes(&fixture, &store, 1), ["flow"]);
    let open = record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow");
    assert_eq!(open.expect("recorded").completed_at_unix_ms, None);

    global.resume_writes();
    drop(global);
    let ran = run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow");
    assert_eq!(ran.expect("completed"), IntentRun::Completed);
    assert_eq!(account_notes(&fixture, &store, 1), ["flow"]);
    fixture.close(store);
}

#[test]
fn a_failed_follow_up_leaves_the_applied_ones_applied_and_a_rerun_completes_the_rest() {
    let fixture = Fixture::new("intent-partial");
    let Opened { store, .. } = fresh(&fixture, "partial", 1);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "flow",
        &fan_out("flow", &[1, 9], false),
        batch_at(AT_UNIX_MS),
    );
    // Account 9 has no keys yet: its follow-up is refused.
    let failed = failed_run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow");
    assert_eq!(failed.id, id("flow"));
    assert!(matches!(
        &failed.failure,
        IntentFailure::FollowUp { target, source }
            if *target == DatabaseName::Account(account(9))
                && matches!(**source, StoreError::UnknownAccount { .. })
    ));
    assert_eq!(account_notes(&fixture, &store, 1), ["flow"]);
    let open = record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow").expect("recorded");
    assert_eq!(open.completed_at_unix_ms, None);

    fixture.create_account_keys(&store, account(9));
    let ran = run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "flow");
    assert_eq!(ran.expect("completed"), IntentRun::Completed);
    assert_eq!(account_notes(&fixture, &store, 1), ["flow"]);
    assert_eq!(account_notes(&fixture, &store, 9), ["flow"]);
    fixture.close(store);
}

#[test]
fn the_sweep_completes_every_open_intent_in_creation_order_before_the_open_returns() {
    let fixture = Fixture::new("intent-crash");
    let Opened { store, clock } = fresh(&fixture, "crash", 2);
    for (text, accounts) in [("first", [1, 2]), ("second", [2, 1])] {
        start::<GlobalNotes>(
            &fixture,
            &store,
            text,
            &fan_out(text, &accounts, true),
            noted(IntentHome::Global, text, AT_UNIX_MS),
        );
    }
    start::<QueueNotes>(
        &fixture,
        &store,
        "queued",
        &fan_out("queued", &[1], true),
        noted(IntentHome::Queue, "queued", AT_UNIX_MS),
    );
    // Stopped after the commits of the starts: nothing ran a follow-up.
    fixture.close(store);

    let refused = fixture.try_open("crash", &registry());
    assert!(matches!(
        refused,
        Err(StoreError::NoIntentHandler {
            home: IntentHome::Global,
            ..
        })
    ));

    let store = open(&fixture, "crash", FlakyNotes::default(), &clock);
    assert_eq!(store.intent_sweep().completed, 3);
    assert!(store.intent_sweep().failed.is_empty());
    for number in [1, 2] {
        assert_eq!(
            account_notes(&fixture, &store, number)[..2],
            ["first", "second"]
        );
    }
    assert_eq!(account_notes(&fixture, &store, 1)[2], "queued");
    assert_eq!(notes(&fixture, &store, QUEUE, "first"), 1);
    assert_eq!(notes(&fixture, &store, QUEUE, "second"), 1);
    assert_eq!(notes(&fixture, &store, GLOBAL, "queued"), 1);
    assert_eq!(notes(&fixture, &store, QUEUE, "queued"), 1);
    for (kind, text) in [
        (IntentKind::TEST_GLOBAL_NOTES, "first"),
        (IntentKind::TEST_GLOBAL_NOTES, "second"),
        (IntentKind::TEST_QUEUE_NOTES, "queued"),
    ] {
        let completed = record(&fixture, &store, kind, text).expect("recorded");
        assert!(completed.completed_at_unix_ms.is_some(), "{text}");
    }
    fixture.close(store);

    let store = open(&fixture, "crash", FlakyNotes::default(), &clock);
    assert_eq!(store.intent_sweep().completed, 0);
    assert_eq!(account_notes(&fixture, &store, 1).len(), 3);
    fixture.close(store);
}

#[test]
fn the_sweep_reads_past_a_page_of_open_intents_in_creation_order() {
    let fixture = Fixture::new("intent-pages");
    let Opened { store, clock } = fresh(&fixture, "pages", 1);
    let texts: Vec<String> = (0..=INTENT_ROWS_PER_TRANSACTION)
        .map(|index| format!("flow {index:05}"))
        .collect();
    for text in &texts {
        start::<GlobalNotes>(
            &fixture,
            &store,
            text,
            &fan_out(text, &[1], false),
            batch_at(AT_UNIX_MS),
        );
    }
    fixture.close(store);

    let store = open(&fixture, "pages", FlakyNotes::default(), &clock);
    assert_eq!(
        store.intent_sweep().completed,
        u64::try_from(texts.len()).expect("a small count")
    );
    assert!(store.intent_sweep().failed.is_empty());
    assert_eq!(account_notes(&fixture, &store, 1), texts);
    fixture.close(store);
}

#[test]
fn an_open_refused_for_a_missing_handler_runs_no_intent() {
    let fixture = Fixture::new("intent-refused");
    let Opened { store, clock } = fresh(&fixture, "refused", 1);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "global",
        &fan_out("global", &[1], true),
        batch_at(AT_UNIX_MS),
    );
    start::<QueueNotes>(
        &fixture,
        &store,
        "queued",
        &fan_out("queued", &[], false),
        batch_at(AT_UNIX_MS),
    );
    fixture.close(store);

    let without_queue = Arc::new(
        IntentRegistry::builder()
            .handler(GlobalNotes)
            .build()
            .expect("one handler"),
    );
    let refused =
        fixture.open_with_intents("refused", &registry(), &without_queue, dyn_clock(&clock));
    assert!(matches!(
        refused,
        Err(StoreError::NoIntentHandler { home: IntentHome::Queue, code })
            if code == IntentKind::TEST_QUEUE_NOTES.code()
    ));

    let store = fixture.open_unswept(
        "refused",
        &registry(),
        &intents(FlakyNotes::default()),
        dyn_clock(&clock),
    );
    let open = record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "global");
    assert_eq!(open.expect("recorded").completed_at_unix_ms, None);
    assert_eq!(fixture.count(&store, QUEUE, "beta_queue_notes"), 0);
    assert_eq!(account_notes(&fixture, &store, 1), Vec::<String>::new());
    fixture.close(store);
}

#[test]
fn the_sweep_opens_only_the_account_databases_its_intents_name() {
    let fixture = Fixture::new("intent-scope");
    let Opened { store, clock } = fresh(&fixture, "scope", 5);
    for number in 1..=5 {
        let mut batch = batch_at(AT_UNIX_MS);
        batch.push::<Beta>(note(DatabaseKind::Account, "before"));
        fixture
            .submit(&store, DatabaseName::Account(account(number)), batch)
            .expect("note kept");
    }
    start::<GlobalNotes>(
        &fixture,
        &store,
        "two",
        &fan_out("two", &[2], false),
        batch_at(AT_UNIX_MS),
    );
    start::<QueueNotes>(
        &fixture,
        &store,
        "four",
        &fan_out("four", &[4], false),
        batch_at(AT_UNIX_MS),
    );
    fixture.close(store);

    let store = open(&fixture, "scope", FlakyNotes::default(), &clock);
    assert_eq!(store.intent_sweep().completed, 2);
    assert_eq!(
        store.open_accounts().expect("open"),
        [account(2), account(4)]
    );
    fixture.close(store);
}

#[test]
fn a_failing_handler_leaves_its_intent_open_and_named_while_the_others_complete_and_the_store_opens()
 {
    let fixture = Fixture::new("intent-failure");
    let Opened { store, clock } = fresh(&fixture, "failure", 1);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "before",
        &fan_out("before", &[1], false),
        batch_at(AT_UNIX_MS),
    );
    start::<FlakyNotes>(
        &fixture,
        &store,
        "flaky",
        &fan_out("flaky", &[1], true),
        batch_at(AT_UNIX_MS),
    );
    start::<GlobalNotes>(
        &fixture,
        &store,
        "after",
        &fan_out("after", &[1], false),
        batch_at(AT_UNIX_MS),
    );
    start::<QueueNotes>(
        &fixture,
        &store,
        "queued",
        &fan_out("queued", &[1], false),
        batch_at(AT_UNIX_MS),
    );
    fixture.close(store);

    let flaky = FlakyNotes::default();
    flaky.failing.store(true, Ordering::Relaxed);
    let failing = Arc::clone(&flaky.failing);
    let store = open(&fixture, "failure", flaky, &clock);
    let sweep = store.intent_sweep();
    assert_eq!(sweep.completed, 3);
    assert_eq!(sweep.unreported, 0);
    let [failed] = &sweep.failed[..] else {
        panic!("one intent fails: {:?}", sweep.failed);
    };
    assert_eq!(
        (failed.home, failed.kind, failed.id.clone()),
        (
            IntentHome::Global,
            IntentKind::TEST_FLAKY_NOTES,
            id("flaky")
        )
    );
    assert!(matches!(failed.failure, IntentFailure::Handler(_)));
    let message = failed.to_string();
    assert!(
        message.contains(IntentKind::TEST_FLAKY_NOTES.name()) && message.contains("flaky"),
        "{message}"
    );
    assert_eq!(
        account_notes(&fixture, &store, 1),
        ["before", "after", "queued"]
    );
    assert_eq!(notes(&fixture, &store, QUEUE, "flaky"), 0);
    let open_intent =
        record(&fixture, &store, IntentKind::TEST_FLAKY_NOTES, "flaky").expect("recorded");
    assert_eq!(open_intent.completed_at_unix_ms, None);

    failing.store(false, Ordering::Relaxed);
    let ran = run(&fixture, &store, IntentKind::TEST_FLAKY_NOTES, "flaky");
    assert_eq!(ran.expect("completed"), IntentRun::Completed);
    assert_eq!(
        account_notes(&fixture, &store, 1),
        ["before", "after", "queued", "flaky"]
    );
    assert_eq!(notes(&fixture, &store, QUEUE, "flaky"), 1);
    fixture.close(store);
}

#[test]
fn the_sweep_reports_a_bounded_number_of_failures_and_counts_the_rest() {
    let fixture = Fixture::new("intent-failures");
    let Opened { store, clock } = fresh(&fixture, "failures", 1);
    let starts = INTENT_SWEEP_FAILURES_REPORTED + 1;
    for index in 0..starts {
        let text = format!("flaky {index}");
        start::<FlakyNotes>(
            &fixture,
            &store,
            &text,
            &fan_out(&text, &[1], false),
            batch_at(AT_UNIX_MS),
        );
    }
    fixture.close(store);

    let flaky = FlakyNotes::default();
    flaky.failing.store(true, Ordering::Relaxed);
    let store = open(&fixture, "failures", flaky, &clock);
    let sweep = store.intent_sweep();
    assert_eq!(sweep.completed, 0);
    assert_eq!(sweep.failed.len(), INTENT_SWEEP_FAILURES_REPORTED);
    assert_eq!(sweep.failed[0].id, id("flaky 0"));
    assert_eq!(sweep.unreported, 1);
    fixture.close(store);
}

#[test]
fn a_panicking_handler_is_reported_like_a_failing_one() {
    let fixture = Fixture::new("intent-panic");
    let Opened { store, clock } = fresh(&fixture, "panic", 1);
    start::<FlakyNotes>(
        &fixture,
        &store,
        "flaky",
        &fan_out("flaky", &[1], false),
        batch_at(AT_UNIX_MS),
    );
    fixture.close(store);

    let flaky = FlakyNotes::default();
    flaky.panicking.store(true, Ordering::Relaxed);
    let store = open(&fixture, "panic", flaky, &clock);
    let [failed] = &store.intent_sweep().failed[..] else {
        panic!("the intent fails: {:?}", store.intent_sweep().failed);
    };
    assert!(matches!(
        &failed.failure,
        IntentFailure::Panicked { message } if message.contains("panic")
    ));
    assert!(store.writers_alive().expect("open"));
    fixture.close(store);
}

#[test]
fn an_intent_past_its_run_window_is_not_run_and_stays_open() {
    let fixture = Fixture::new("intent-expired");
    let Opened { store, clock } = fresh(&fixture, "expired", 1);
    start::<GlobalNotes>(
        &fixture,
        &store,
        "late",
        &fan_out("late", &[1], false),
        batch_at(AT_UNIX_MS),
    );
    clock.elapse(INTENT_RUN_WINDOW);
    clock.advance(1);
    let failed = failed_run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "late");
    assert!(matches!(
        failed.failure,
        IntentFailure::Expired {
            created_at_unix_ms: AT_UNIX_MS
        }
    ));
    fixture.close(store);

    let store = open(&fixture, "expired", FlakyNotes::default(), &clock);
    assert!(matches!(
        &store.intent_sweep().failed[..],
        [failed] if matches!(failed.failure, IntentFailure::Expired { .. })
    ));
    assert_eq!(account_notes(&fixture, &store, 1), Vec::<String>::new());
    fixture.close(store);
}

/// [`GlobalNotes`] whose flows never expire.
struct LastingNotes;

impl IntentHandler for LastingNotes {
    const KIND: IntentKind = GlobalNotes::KIND;
    const HOME: IntentHome = GlobalNotes::HOME;
    const AUTHORITATIVE: DatabaseKind = GlobalNotes::AUTHORITATIVE;
    const EXPIRES: bool = false;

    type Payload = NoteFanOut;
    type Error = NoteFanOutError;

    fn targets(&self, fan_out: &NoteFanOut) -> Result<Vec<DatabaseName>, NoteFanOutError> {
        GlobalNotes.targets(fan_out)
    }

    fn follow_up(
        &self,
        fan_out: &NoteFanOut,
        target: DatabaseName,
        batch: &mut Batch,
    ) -> Result<(), NoteFanOutError> {
        GlobalNotes.follow_up(fan_out, target, batch)
    }
}

#[test]
fn an_intent_of_a_kind_that_does_not_expire_runs_whatever_its_age() {
    let fixture = Fixture::new("intent-lasting");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let intents = || {
        let handlers = IntentRegistry::builder().handler(LastingNotes);
        Arc::new(handlers.build().expect("one handler"))
    };
    let open = || {
        fixture
            .open_with_intents("lasting", &registry(), &intents(), dyn_clock(&clock))
            .expect("opened")
    };
    let store = open();
    fixture.create_account_keys(&store, account(1));
    for flow in ["on request", "at the start"] {
        let notes = fan_out(flow, &[1], false);
        start::<LastingNotes>(&fixture, &store, flow, &notes, batch_at(AT_UNIX_MS));
    }
    let flows = fixture.run(store.open_flows::<LastingNotes>());
    let texts: Vec<String> = flows
        .expect("read")
        .into_iter()
        .map(|flow| flow.text)
        .collect();
    assert_eq!(texts, ["on request", "at the start"]);
    clock.elapse(INTENT_RUN_WINDOW);
    clock.elapse(INTENT_RUN_WINDOW);
    let ran = run(
        &fixture,
        &store,
        IntentKind::TEST_GLOBAL_NOTES,
        "on request",
    );
    assert_eq!(ran.expect("run"), IntentRun::Completed);
    fixture.close(store);
    let store = open();
    assert_eq!(store.intent_sweep().completed, 1);
    assert_eq!(
        account_notes(&fixture, &store, 1),
        ["on request", "at the start"]
    );
    fixture.close(store);
}

#[test]
fn completed_intents_and_applied_records_are_pruned_after_their_retention() {
    let fixture = Fixture::new("intent-prune");
    let Opened { store, clock } = fresh(&fixture, "prune", 1);
    let flow = |text: &str| {
        start::<GlobalNotes>(
            &fixture,
            &store,
            text,
            &fan_out(text, &[1], false),
            batch_at(clock.now_unix_ms()),
        );
        let ran = run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, text);
        assert_eq!(ran.expect("completed"), IntentRun::Completed);
    };
    let account_database = DatabaseName::Account(account(1));
    let applied_ids = || -> Vec<String> {
        applied(&fixture, &store, account_database)
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    };
    // An open intent is never pruned, however old.
    start::<GlobalNotes>(
        &fixture,
        &store,
        "open",
        &fan_out("open", &[], false),
        batch_at(AT_UNIX_MS),
    );
    flow("old");
    clock.elapse(INTENT_RETENTION.max(INTENT_APPLIED_RETENTION));
    flow("kept");
    assert_eq!(fixture.count(&store, GLOBAL, INTENTS_TABLE), 3);
    assert_eq!(applied_ids(), ["old", "kept"]);

    // Past the interval after which a run records the clock as the mark
    // it prunes up to.
    clock.elapse(WALL_CLOCK_RECORD_INTERVAL);
    clock.advance(1);
    flow("newer");
    assert_eq!(
        record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "old"),
        None
    );
    assert!(matches!(
        run(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "old"),
        Err(StoreError::IntentNotFound { .. })
    ));
    assert_eq!(fixture.count(&store, GLOBAL, INTENTS_TABLE), 3);
    assert_eq!(applied_ids(), ["kept", "newer"]);

    // Without a flow writing there, the maintenance call prunes.
    clock.elapse(INTENT_RETENTION.max(INTENT_APPLIED_RETENTION));
    clock.advance(1);
    assert_eq!(
        fixture
            .run(store.prune_intents(account_database))
            .expect("pruned"),
        2
    );
    assert_eq!(applied_ids(), Vec::<String>::new());
    assert_eq!(fixture.run(store.prune_intents(GLOBAL)).expect("pruned"), 2);
    assert_eq!(fixture.count(&store, GLOBAL, INTENTS_TABLE), 1);
    let open = record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "open");
    assert_eq!(open.expect("kept").completed_at_unix_ms, None);
    assert_eq!(account_notes(&fixture, &store, 1), ["old", "kept", "newer"]);
    fixture.close(store);
}

#[test]
fn a_flow_started_again_after_its_intent_was_pruned_runs_its_follow_ups_again() {
    let fixture = Fixture::new("intent-restart");
    let Opened { store, clock } = fresh(&fixture, "restart", 1);
    let flow = fan_out("again", &[1], false);
    let first = |fixture: &Fixture, store: &Store| {
        let started = start::<GlobalNotes>(fixture, store, "again", &flow, batch_at(AT_UNIX_MS));
        assert!(matches!(started, IntentStart::Started(_)));
        let ran = run(fixture, store, IntentKind::TEST_GLOBAL_NOTES, "again");
        assert_eq!(ran.expect("completed"), IntentRun::Completed);
    };
    first(&fixture, &store);
    let first_ordinal = ordinal(&fixture, &store, IntentHome::Global, "again");

    // Only the home is pruned: the account's record of the first flow is
    // still there when the second flow's follow-up commits, which prunes
    // it in its own transaction once its record is in.
    clock.elapse(INTENT_RETENTION);
    clock.advance(1);
    assert_eq!(fixture.run(store.prune_intents(GLOBAL)).expect("pruned"), 1);
    assert_eq!(
        record(&fixture, &store, IntentKind::TEST_GLOBAL_NOTES, "again"),
        None
    );

    first(&fixture, &store);
    let second_ordinal = ordinal(&fixture, &store, IntentHome::Global, "again");
    assert!(second_ordinal > first_ordinal);
    assert_eq!(account_notes(&fixture, &store, 1), ["again", "again"]);
    assert_eq!(
        applied(&fixture, &store, DatabaseName::Account(account(1))),
        [("again".to_owned(), second_ordinal)]
    );
    fixture.close(store);
}

#[test]
fn a_replay_is_refused_while_an_open_intent_may_still_reach_its_target() {
    let fixture = Fixture::new("intent-replay");
    let Opened { store, clock } = fresh(&fixture, "replay", 3);
    let replay = |name: DatabaseName| fixture.run(store.replay(name, Vec::new()));

    // The home of an open intent.
    start::<QueueNotes>(
        &fixture,
        &store,
        "queued",
        &fan_out("queued", &[], false),
        batch_at(AT_UNIX_MS),
    );
    assert!(matches!(
        replay(QUEUE),
        Err(StoreError::ReplayIntentOpen { target, home: IntentHome::Queue, id: open, .. })
            if target == QUEUE && open == id("queued")
    ));

    // A target an open intent of the other home names.
    start::<GlobalNotes>(
        &fixture,
        &store,
        "pending",
        &fan_out("pending", &[2], false),
        batch_at(AT_UNIX_MS),
    );
    let target = DatabaseName::Account(account(2));
    assert!(matches!(
        replay(target),
        Err(StoreError::ReplayIntentOpen { target: refused, home: IntentHome::Global, id: open, .. })
            if refused == target && open == id("pending")
    ));
    assert_eq!(account_notes(&fixture, &store, 2), Vec::<String>::new());

    // A target holding an applied record alone.
    let mut applied_only = batch_at(AT_UNIX_MS);
    applied_only.intent = Some(IntentStep::Apply {
        home: IntentHome::Global,
        kind: IntentKind::TEST_GLOBAL_NOTES,
        id: id("elsewhere"),
        ordinal: i64::MAX,
        created_at: AT_UNIX_MS,
        clock: dyn_clock(&clock),
        prune_at: AT_UNIX_MS,
    });
    let third = DatabaseName::Account(account(3));
    fixture
        .submit(&store, third, applied_only)
        .expect("an applied record alone");
    assert!(matches!(
        replay(third),
        Err(StoreError::ReplayTargetNotEmpty { database }) if database == third
    ));

    // A database no open intent names replays.
    let first = DatabaseName::Account(account(1));
    assert!(replay(first).is_ok());

    // A home whose intents are all complete still holds them.
    let ran = run(&fixture, &store, IntentKind::TEST_QUEUE_NOTES, "queued");
    assert_eq!(ran.expect("completed"), IntentRun::Completed);
    assert!(matches!(
        replay(QUEUE),
        Err(StoreError::ReplayTargetNotEmpty { database }) if database == QUEUE
    ));
    fixture.close(store);
}
