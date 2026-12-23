//! The flows their owner runs: the two records the store keeps for them, and
//! that neither the sweep nor the maintenance touches them.

use std::future::poll_fn;
use std::num::NonZeroU64;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::{INTENT_ROWS_PER_TRANSACTION, INTENT_RUN_WINDOW};
use tabellarius_types::{Clock, ManualClock};

use crate::intents::{
    IntentHandler, IntentHome, IntentId, IntentRegistry, IntentRegistryError, IntentStart,
    IntentSweep,
};
use crate::oplog_test_support::{AT_UNIX_MS, Fixture, QUEUE, every_family, note};
use crate::ops::DatabaseKind;
use crate::owned_flows::{OpenFlow, OpenFlows, OwnedFlow};
use crate::test_families::{Beta, GlobalNotes, NoteFanOut, QueueNotes};
use crate::{Batch, DatabaseName, PausePoint, Store, StoreError};

/// How long the test waits for a writer to stop. It is no measure of speed.
const PAUSE: Duration = Duration::from_secs(60);

/// The text of a note its owner puts in account databases.
struct OwnedNotes;

impl OwnedFlow for OwnedNotes {
    const KIND: IntentKind = IntentKind::TEST_QUEUE_NOTES;
    const HOME: IntentHome = IntentHome::Queue;
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Queue;

    type Payload = String;
}

fn first() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN)
}

fn open(fixture: &Fixture, clock: &Arc<ManualClock>) -> Store {
    let intents = IntentRegistry::builder()
        .handler(GlobalNotes)
        .owned_flow::<OwnedNotes>()
        .build()
        .expect("one of each kind");
    let families = every_family().build().expect("the families register");
    let clock = Arc::clone(clock) as Arc<dyn Clock>;
    fixture
        .open_with_intents("owned", &Arc::new(families), &Arc::new(intents), clock)
        .expect("opened")
}

fn id(text: &str) -> IntentId {
    IntentId::new(text).expect("a valid intent id")
}

fn empty_batch() -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::System, AT_UNIX_MS)
}

/// A batch that adds the note `text` to a database of `kind`.
fn noted(kind: DatabaseKind, text: &str) -> Batch {
    let mut batch = empty_batch();
    batch.push::<Beta>(note(kind, text));
    batch
}

fn start(fixture: &Fixture, store: &Store, text: &str) -> Result<IntentStart, StoreError> {
    let batch = noted(DatabaseKind::Queue, text);
    fixture.run(store.start_owned::<OwnedNotes>(id(text), &text.to_owned(), batch))
}

fn find(fixture: &Fixture, store: &Store, text: &str) -> Option<OpenFlow<OwnedNotes>> {
    fixture
        .run(store.owned_flow::<OwnedNotes>(&id(text)))
        .expect("read")
}

/// Every open flow, page by page.
fn all_open(fixture: &Fixture, store: &Store) -> Vec<String> {
    let (found, unreadable) = pages(fixture, store);
    assert_eq!(unreadable, []);
    found
}

/// What the open flows carry, page by page, and the ids of those that carry
/// nothing that can be read.
fn pages(fixture: &Fixture, store: &Store) -> (Vec<String>, Vec<IntentId>) {
    let (mut found, mut unreadable) = (Vec::new(), Vec::new());
    let mut last: Option<OpenFlows<OwnedNotes>> = None;
    loop {
        let page = fixture
            .run(store.owned_flows::<OwnedNotes>(last.as_ref()))
            .expect("read");
        if page.is_empty() {
            return (found, unreadable);
        }
        assert!(page.flows.len() + page.unreadable.len() <= INTENT_ROWS_PER_TRANSACTION);
        found.extend(page.flows.iter().map(|flow| flow.payload.clone()));
        unreadable.extend(page.unreadable.iter().cloned());
        last = Some(page);
    }
}

fn follow_up(fixture: &Fixture, store: &Store, flow: &OpenFlow<OwnedNotes>) -> bool {
    let batch = noted(DatabaseKind::Account, &flow.payload);
    let target = DatabaseName::Account(first());
    fixture
        .run(store.follow_up_owned(flow, target, batch))
        .expect("committed")
        .is_some()
}

fn count(fixture: &Fixture, store: &Store, name: DatabaseName, table: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {table}");
    fixture
        .run(store.read(name, move |connection| {
            connection.query_row(&sql, [], |row| row.get(0))
        }))
        .expect("counted")
}

#[test]
fn an_owner_applies_each_follow_up_once_and_completes_the_flow() {
    let fixture = Fixture::new("owned-once");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let store = open(&fixture, &clock);
    fixture.create_account_keys(&store, first());
    clock.advance(5);
    let started = start(&fixture, &store, "a").expect("started");
    assert!(matches!(started, IntentStart::Started(_)));
    let flow = find(&fixture, &store, "a").expect("open");
    assert_eq!(flow.payload, "a");
    assert_eq!(flow.created_at_unix_ms, AT_UNIX_MS + 5, "the store's clock");

    assert!(follow_up(&fixture, &store, &flow));
    let store = {
        fixture.close(store);
        open(&fixture, &clock)
    };
    let flow = find(&fixture, &store, "a").expect("open until its owner completes it");
    assert!(!follow_up(&fixture, &store, &flow), "applied already");
    let account = DatabaseName::Account(first());
    assert_eq!(count(&fixture, &store, account, "beta_account_notes"), 1);

    for _ in 0..2 {
        fixture
            .run(store.complete_owned(&flow))
            .expect("completed, and once more");
    }
    assert!(find(&fixture, &store, "a").is_none());
    assert_eq!(all_open(&fixture, &store), [""; 0]);
    let again = start(&fixture, &store, "a").expect("known");
    let IntentStart::Existing(record) = again else {
        panic!("the flow is known");
    };
    assert!(record.completed_at_unix_ms.is_some());
    assert_eq!(count(&fixture, &store, QUEUE, "beta_queue_notes"), 1);
    fixture.close(store);
}

/// Whatever its age, too.
#[test]
fn neither_the_sweep_nor_the_maintenance_runs_or_counts_an_owned_flow() {
    let fixture = Fixture::new("owned-left");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let store = open(&fixture, &clock);
    fixture.create_account_keys(&store, first());
    // More than a page of them, in front of the flow of a handler.
    let flows: Vec<String> = (0..=INTENT_ROWS_PER_TRANSACTION)
        .map(|number| format!("flow {number}"))
        .collect();
    for flow in &flows {
        start(&fixture, &store, flow).expect("started");
    }
    let notes = NoteFanOut {
        text: "handled".to_owned(),
        accounts: vec![first()],
        server: false,
        home: false,
    };
    fixture
        .run(store.start_intent::<GlobalNotes>(id("handled"), &notes, empty_batch()))
        .expect("started");
    assert_eq!(fixture.run(store.open_intents()).expect("counted"), 1);
    assert_eq!(all_open(&fixture, &store), flows);

    clock.elapse(INTENT_RUN_WINDOW * 2);
    let report = fixture.run(store.maintain(&NoAlerts)).expect("maintained");
    // The one of the handler expired, and is all there is to report.
    let assert_one = |sweep: &IntentSweep| {
        let [failed] = &sweep.failed[..] else {
            panic!("{sweep:?}");
        };
        assert_eq!(failed.kind, GlobalNotes::KIND);
        assert_eq!((sweep.completed, sweep.unreported), (0, 0));
    };
    assert_one(&report.intents);
    fixture.close(store);
    let store = open(&fixture, &clock);
    assert_one(store.intent_sweep());
    assert_eq!(all_open(&fixture, &store), flows);
    fixture.close(store);
}

/// Wherever it stands on its page, the last place included, from which the
/// next page goes on.
#[test]
fn a_flow_that_carries_nothing_readable_hides_no_other() {
    let fixture = Fixture::new("owned-unreadable");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let store = open(&fixture, &clock);
    let mut flows: Vec<String> = (0..INTENT_ROWS_PER_TRANSACTION + 2)
        .map(|number| format!("flow {number}"))
        .collect();
    for flow in &flows {
        start(&fixture, &store, flow).expect("started");
    }
    let damaged = [INTENT_ROWS_PER_TRANSACTION - 1, 0].map(|index| id(&flows.remove(index)));
    for id in &damaged {
        // The length of a text, without the text.
        let damage = format!("UPDATE store_intents SET payload = x'05' WHERE id = '{id}'");
        fixture.run(store.tamper(QUEUE, damage)).expect("damaged");
    }
    let (found, mut unreadable) = pages(&fixture, &store);
    unreadable.reverse();
    assert_eq!((found, unreadable), (flows, damaged.to_vec()));
    let alone = fixture.run(store.owned_flow::<OwnedNotes>(&damaged[0]));
    assert!(matches!(alone, Err(StoreError::Codec(_))));
    fixture.close(store);
}

/// The one asked for last is asked about in between.
#[test]
fn an_owner_learns_where_a_flow_was_applied() {
    let fixture = Fixture::new("owned-applied");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let store = open(&fixture, &clock);
    fixture.create_account_keys(&store, first());
    let account = DatabaseName::Account(first());
    let flows = ["a", "b"].map(|text| {
        start(&fixture, &store, text).expect("started");
        find(&fixture, &store, text).expect("open")
    });
    let applied = |flow| {
        let applied = fixture.run(store.owned_applied(flow, account));
        applied.expect("read")
    };
    let at_last = |flow| {
        let applied = fixture.run(store.owned_applied_at_last(flow, account));
        applied.expect("read")
    };
    assert!(!applied(&flows[0]) && !at_last(&flows[0]));
    assert!(follow_up(&fixture, &store, &flows[0]));
    assert!(applied(&flows[0]) && at_last(&flows[0]));
    assert!(!applied(&flows[1]), "each by itself");

    // Its writer has the follow-up and nobody waits for the answer.
    store
        .arm_pause(PausePoint::AccountWriterCommit)
        .expect("open");
    {
        let batch = noted(DatabaseKind::Account, "b");
        let mut follow_up = pin!(store.follow_up_owned(&flows[1], account, batch));
        fixture.run(poll_fn(|context| {
            assert!(follow_up.as_mut().poll(context).is_pending());
            Poll::Ready(())
        }));
        let paused = store.wait_paused(PausePoint::AccountWriterCommit, PAUSE);
        assert!(paused.expect("open"));
    }
    assert!(!applied(&flows[1]));
    {
        let mut asked = pin!(store.owned_applied_at_last(&flows[1], account));
        fixture.run(poll_fn(|context| {
            assert!(asked.as_mut().poll(context).is_pending());
            Poll::Ready(())
        }));
        store
            .release_pause(PausePoint::AccountWriterCommit)
            .expect("open");
        assert!(fixture.run(asked).expect("read"));
    }
    fixture.close(store);
}

#[test]
fn an_owned_flow_is_started_and_run_by_its_owner_alone() {
    let fixture = Fixture::new("owned-alone");
    let clock = Arc::new(ManualClock::new(AT_UNIX_MS));
    let store = open(&fixture, &clock);
    let notes = NoteFanOut {
        text: "x".to_owned(),
        accounts: Vec::new(),
        server: false,
        home: false,
    };
    let started = fixture.run(store.start_intent::<QueueNotes>(id("x"), &notes, empty_batch()));
    assert!(matches!(
        started,
        Err(StoreError::IntentHandlerMismatch { kind }) if kind == OwnedNotes::KIND
    ));
    start(&fixture, &store, "a").expect("started");
    let ran = fixture.run(store.run_intent(OwnedNotes::KIND, &id("a")));
    assert!(matches!(
        ran,
        Err(StoreError::IntentRunByItsOwner { kind }) if kind == OwnedNotes::KIND
    ));
    // Only its owner knows where it goes.
    let target = DatabaseName::Account(first());
    let replayed = fixture.run(store.replay(target, Vec::new()));
    assert!(matches!(
        replayed,
        Err(StoreError::ReplayIntentOpen { code, .. }) if code == OwnedNotes::KIND.code()
    ));
    fixture.close(store);
}

#[test]
fn an_owner_counts_as_the_handler_of_its_kind() {
    let twice = IntentRegistry::builder()
        .handler(QueueNotes)
        .owned_flow::<OwnedNotes>()
        .build();
    let kind = OwnedNotes::KIND;
    assert_eq!(
        twice.err(),
        Some(IntentRegistryError::DuplicateHandler { kind })
    );
    let intents = IntentRegistry::builder()
        .owned_flow::<OwnedNotes>()
        .build()
        .expect("one");
    assert_eq!(intents.require(&[kind]), Ok(()));
    assert_eq!(intents.home(kind), Some(IntentHome::Queue));
    assert_eq!(intents.authoritative(kind), Some(DatabaseKind::Queue));
}
