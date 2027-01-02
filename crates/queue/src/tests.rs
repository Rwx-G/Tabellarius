//! The records over a real store: what is accepted and refused, what becomes
//! of a record and of its body, what a crash or a full disk leaves.

mod accept;
mod attempts;
mod bodies;
mod bounces;
mod failure_classes;
mod fallbacks;
mod history;
mod known_answers;
mod outbound;
mod outcomes;
mod policies;
mod sending_counts;
mod suppressed;
mod unsubscribes;

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tabellarius_identity::IdentityFamily;
use tabellarius_store::test_families::{Beta, NoteFanOut, QueueNotes, test_master_keys};
use tabellarius_store::{
    Batch, DatabaseName, IntentId, IntentRegistry, IntentStart, KeyringFamily, PausePoint,
    Registry, SequenceFamily, Store, StoreError,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::peer::OriginalClient;

use crate::{
    DropReason, Envelope, Findings, InboundId, InboundMessage, InboundRecord, Outcome, QueueError,
    QueueFamily, Recipient, RecordState, Target, accept, open_records, read_body, record,
    set_outcomes,
};

const AT: i64 = 1_796_515_200_000;
const QUEUE: DatabaseName = DatabaseName::Queue;
const CLOSED: Outcome = Outcome::Dropped(DropReason::AccountClosed);

/// A data directory of its own, whatever its name, removed on drop.
struct Site(PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Site {
    fn new(name: &str) -> Self {
        Self::under(&std::env::temp_dir(), name)
    }

    fn under(directory: &Path, name: &str) -> Self {
        // A store that was dropped may still close the files of the one before.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = format!("tabellarius-queue-{}-{number}-{name}", std::process::id());
        let root = directory.join(root);
        std::fs::create_dir_all(root.join("data")).expect("created");
        Self(root)
    }

    async fn open(&self) -> Store {
        self.open_at(Arc::new(ManualClock::new(AT))).await
    }

    async fn open_at(&self, clock: Arc<ManualClock>) -> Store {
        let handlers = IntentRegistry::builder().handler(QueueNotes);
        Store::open_with_intents(
            self.0.join("data"),
            test_master_keys(&self.0.join("credentials")).expect("KEK"),
            Arc::new(registry()),
            Arc::new(handlers.build().expect("handlers")),
            clock,
        )
        .await
        .expect("opened")
    }

    fn body(&self, record: InboundId) -> PathBuf {
        self.0.join("data/queue/blobs").join(record.to_string())
    }

    /// The names of the files of the bodies, unfinished ones included.
    fn files(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.0.join("data/queue/blobs")) else {
            return Vec::new();
        };
        entries
            .map(|entry| {
                let name = entry.expect("listed").file_name();
                name.into_string().expect("text")
            })
            .collect()
    }
}

fn registry() -> Registry {
    Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<IdentityFamily>()
        .family::<QueueFamily>()
        .family::<Beta>()
        .build()
        .expect("registry")
}

fn system() -> Actor {
    Actor::new(Principal::System)
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

fn target(number: u64) -> Target {
    Target {
        account: account(number),
        tag: None,
    }
}

fn recipient(address: &str) -> Recipient {
    Recipient {
        address: address.to_owned(),
        notify: None,
        original: None,
    }
}

fn envelope() -> Envelope {
    Envelope {
        peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        hello: "mx.example.net".to_owned(),
        client: OriginalClient {
            address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
            helo: Some("client.example.net".to_owned()),
        },
        received_id: "a2b3c4d5e6f7".to_owned(),
        received: vec!["from mx.example.net".to_owned()],
        size: 1,
        sender: Some("user03@example.net".to_owned()),
        smtputf8: false,
        returned: None,
        id: None,
        recipients: vec![recipient("team@example.org")],
    }
}

/// A message with `body`, for the accounts `targets`.
fn message(
    body: &[u8],
    targets: Vec<Target>,
) -> InboundMessage<impl Fn() -> Cursor<Vec<u8>> + use<>> {
    let body = body.to_vec();
    InboundMessage {
        envelope: envelope(),
        findings: Findings::default(),
        targets,
        accepted_at_unix_ms: AT,
        body: move || Cursor::new(body.clone()),
    }
}

/// Accepts `message` in a commit of its own.
async fn accepted<R: std::io::Read + Send + 'static>(
    store: &Store,
    message: InboundMessage<impl Fn() -> R>,
) -> Result<InboundId, QueueError> {
    accept(store, system(), message, |_, batch| {
        store.submit(QUEUE, batch)
    })
    .await
    .map(|(record, _)| record)
}

/// Accepts a message for `count` accounts.
async fn for_many(store: &Store, count: usize) -> InboundId {
    let targets = (1..=count as u64).map(target).collect();
    accepted(store, message(b"x", targets))
        .await
        .expect("accepted")
}

/// Accepts a message for the accounts 1 and 2.
async fn for_two(store: &Store, body: &[u8]) -> InboundId {
    accepted(store, message(body, vec![target(1), target(2)]))
        .await
        .expect("accepted")
}

async fn set(
    store: &Store,
    record: InboundId,
    number: u64,
    outcome: Outcome,
) -> Result<bool, QueueError> {
    set_outcomes(store, system(), AT, record, [(account(number), outcome)]).await
}

async fn found(store: &Store, id: InboundId) -> InboundRecord {
    record(store, id).await.expect("read").expect("there")
}

async fn body_of(store: &Store, record: InboundId) -> Result<Vec<u8>, QueueError> {
    read_body(store, record, Vec::new())
        .await
        .map(|(_, body)| body)
}

/// The ids of all the open records, page by page.
async fn all_open(store: &Store) -> Vec<InboundId> {
    let mut open = Vec::new();
    let mut after = None;
    loop {
        let page = open_records(store, after).await.expect("read");
        let Some(last) = page.last() else {
            return open;
        };
        after = Some(last.position);
        open.extend(page.iter().map(|listed| listed.record));
    }
}

async fn count(store: &Store, table: &'static str) -> i64 {
    store
        .read(QUEUE, move |connection| {
            connection.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
        })
        .await
        .expect("read")
}

/// Two passes of the blob collection without a grace, which delete every
/// file no row names; returns how many.
async fn collect(store: &Store) -> u64 {
    let mut deleted = 0;
    for _ in 0..2 {
        deleted += store
            .collect_blobs_for_tests(QUEUE, Duration::ZERO, Duration::ZERO)
            .await
            .expect("collected");
    }
    deleted
}

/// Has each `change` of a row of `table` do nothing.
async fn stays(store: &Store, change: &str, table: &str) {
    let stays =
        format!("CREATE TRIGGER stays BEFORE {change} ON {table} BEGIN SELECT RAISE(IGNORE); END");
    store.tamper(QUEUE, stays).await.expect("added");
}

/// What `work` gives, which must end.
async fn in_time<T>(work: impl Future<Output = T>) -> T {
    let ended = tokio::time::timeout(Duration::from_secs(20), work).await;
    ended.expect("it ends")
}

/// Waits until a job of `store` stops at `point`.
async fn wait_paused(store: &Store, point: PausePoint) {
    while !store.wait_paused(point, Duration::ZERO).expect("open") {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn is_disk_full(error: &QueueError) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = source {
        if let Some(io) = error.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::StorageFull
        {
            return true;
        }
        source = error.source();
    }
    false
}

/// The store error of `error`.
fn store_error(error: &QueueError) -> &StoreError {
    match error {
        QueueError::Store(error) => error,
        error => panic!("{error}"),
    }
}

/// Starts the flow `flow` with `batch`: an intent of `queue.db`, which
/// nothing runs.
async fn start_flow(store: &Store, flow: &str, batch: Batch) -> Result<IntentStart, StoreError> {
    let nothing = NoteFanOut {
        text: String::new(),
        accounts: Vec::new(),
        server: false,
        home: false,
    };
    let id = IntentId::new(flow).expect("an id");
    store.start_intent::<QueueNotes>(id, &nothing, batch).await
}
