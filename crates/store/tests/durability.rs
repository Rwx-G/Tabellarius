//! The crash and power-loss tests of AD-8 (NFR-11, NFR-12). The three
//! tests are `#[ignore]`: the forced-kill loop and the recovery time of a
//! large account run in the nightly tier (`sh scripts/check.sh kills`),
//! the power cuts in the release tier (`sh scripts/check.sh powerloss`).
//! `child_process` is not ignored: it is the child those tests start, and
//! returns at once when the test harness runs it on its own. The binary
//! needs the `test-families` feature, for the maintenance entry with a
//! short blob grace and a low rotation threshold.
//!
//! Each test starts this test binary as a child process doing mixed writes:
//! account blobs and the messages naming them in several account
//! databases, queue blobs and the queue entries naming them, removals of
//! both, batches of two families in `global.db`, and cross-store flows
//! (AD-27): a note started in `global.db` or `queue.db` with its intent and
//! fanned out to one or several account databases and the other server
//! database, the sample of Shadow mode, begun, filled and ended with the note
//! its end leaves in `global.db`, while a thread of the child runs the store's maintenance
//! (story 1.19) with a short blob grace and a low rotation threshold, so
//! between kills its databases rotate, sweep and retire key generations
//! and its blobs are collected and re-sealed. After every write commits,
//! the child appends a line naming it to a side channel and fsyncs it; the side channel lives
//! outside the data directory, so what it holds is what the child was
//! told was durable. The child is then killed with SIGKILL (and, for the
//! power cuts, every write it did not fsync dropped), and the store is
//! checked: it opens, its startup sweep leaving no intent open, every
//! database passes `PRAGMA integrity_check`, every acknowledged write is
//! present, every flow started is complete with each follow-up applied
//! exactly once (a flow whose start was not acknowledged either that or
//! wholly absent), a Shadow mode that began has every row and blob of its
//! sample while one that ended has left its note and no file, no row names a missing or unreadable blob, and two
//! collection passes with no grace leave in each blob directory exactly
//! the blobs a row names.
//!
//! In every third run the child also tears one write of the store's files
//! (story 1.20, the `vfs` `fault-injection` feature `test-families`
//! enables): a write to a database file or, in turn, to a WAL, from the
//! recovery at its start on, writes part of its bytes and its thread stops
//! there, as at a power failure, before the kill. At least half the armed
//! children must tear their write, and a loop arming enough of them must
//! tear both kinds of file. Every fourth forced kill lands on a
//! nearly full file system, in turn a size-capped tmpfs and, where
//! `scripts/check.sh` mounts one, a size-capped ext4 volume, where a full
//! disk shows as ext4 reports it.

#![forbid(unsafe_code)]

mod common;
mod lazyfs;
#[allow(
    dead_code,
    reason = "this binary writes through the owners' ops and uses only part of their helpers"
)]
mod owners;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::num::NonZeroU64;
use std::ops::Add;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

use tabellarius_crypto::{BlobError, BlobId, MasterKeys};
use tabellarius_store::test_families::{
    Beta, BetaOp, GlobalNotes, Note, NoteFanOut, QueueNotes, ZETA_SAMPLES, Zeta,
};
use tabellarius_store::{
    Batch, BlobRefusal, Committed, DatabaseName, IntentHome, IntentId, IntentRegistry,
    KeyringFamily, Registry, ShadowBegun, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::{AccountId, AllocatedId, QueueBlobId};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::{Clock, SystemClock};
use tabellarius_vfs::faults::tear_write;
use tabellarius_vfs::{FileRole, VfsError};

use lazyfs::{DEFAULT_POWER_CUTS, LazyFs, POWER_CUTS};
use owners::delta::{self, Delta};
use owners::epsilon::{self, Epsilon};
use owners::eta::{AddRow, Eta, EtaOp, MESSAGES, QUEUE_ENTRIES, RemoveRow, RowId};

/// The role of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_DURABILITY_CHILD";
const CHILD_DATA: &str = "TABELLARIUS_DURABILITY_DATA";
const CHILD_CREDENTIALS: &str = "TABELLARIUS_DURABILITY_CREDENTIALS";
const CHILD_ACKS: &str = "TABELLARIUS_DURABILITY_ACKS";
const CHILD_SEED: &str = "TABELLARIUS_DURABILITY_SEED";
/// Set when the child writes on a nearly full file system, where its
/// writes are expected to fail.
const CHILD_NEAR_FULL: &str = "TABELLARIUS_DURABILITY_NEAR_FULL";
/// When set, the child first writes messages into account 1 until their
/// blobs hold this many bytes.
const CHILD_BUILD_BYTES: &str = "TABELLARIUS_DURABILITY_BUILD_BYTES";
/// When set, `<nth> <kept> <role>`: the child tears its `nth` write to a
/// store file of `role` (0 the database files, 1 the WALs), keeping a
/// prefix drawn from `kept` (`faults::tear_write`).
const CHILD_TEAR: &str = "TABELLARIUS_DURABILITY_TEAR";

/// The number of forced kills.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The blob bytes of the account whose recovery is timed; the nightly job
/// sets 5 GB (NFR-11).
const RECOVERY_BYTES: &str = "TABELLARIUS_RECOVERY_BYTES";
const DEFAULT_RECOVERY_BYTES: u64 = 32 * 1024 * 1024;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";
/// A size-capped file system for the nearly full runs; `scripts/check.sh`
/// mounts one.
const SMALL_FS: &str = "TABELLARIUS_SMALL_FS";
/// Set by `scripts/check.sh` so a missing [`SMALL_FS`] fails the loop
/// rather than leaving the nearly full runs out; `CI` does the same.
const REQUIRE_SMALL_FS: &str = "TABELLARIUS_REQUIRE_SMALL_FS";
/// A size-capped ext4 volume for half the nearly full runs of the forced
/// kills; the kills tier of `scripts/check.sh` mounts one on a loop device.
const EXT4_FS: &str = "TABELLARIUS_EXT4_FS";
/// Set by `scripts/check.sh` so a missing [`EXT4_FS`] fails the forced
/// kills; `CI` does the same.
const REQUIRE_EXT4_FS: &str = "TABELLARIUS_REQUIRE_EXT4_FS";

const READY: &str = "durability child ready";
const BUILT: &str = "durability child built";
const CHILD_ERROR: &str = "durability child error: ";
/// What starts the line of a write or a start the nearly full file system
/// refused for lack of space.
const CHILD_REFUSED: &str = "durability child refused: ";
/// Printed when a write's blob was collected before its op committed, or
/// sealed under a key generation retired before it was published, and the
/// write was made again.
const CHILD_RETRIED: &str = "durability child retried";
/// What starts the line of a collection pass of the child that deleted
/// files, with their number.
const CHILD_COLLECTED: &str = "durability child collected ";
/// What starts the line of a maintenance call of the child that added or
/// retired key generations, with their numbers.
const CHILD_KEYS: &str = "durability child keys ";
/// Printed when an end of Shadow mode was acknowledged.
const CHILD_SHADOW_ENDED: &str = "durability child ended Shadow mode";
/// Printed when the child tore the write it was told to.
const CHILD_TORN: &str = "durability child torn";

/// The grace and the minimum interval of the child's collection passes:
/// shorter than a child's life, so its passes delete blobs it left
/// unreferenced while its writes run and name blobs again.
const CHILD_GRACE: Duration = Duration::from_millis(300);
const CHILD_MIN_INTERVAL: Duration = Duration::from_millis(50);
/// The seals after which the child's maintenance rotates a page key: low
/// enough that the databases rotate within a child's life, and at once
/// after each restart, whose persisted seal reservation is above it.
const CHILD_ROTATION_SEALS: u64 = 2_000;
/// The pause between two maintenance calls of the child.
const CHILD_MAINTENANCE_PAUSE: Duration = Duration::from_millis(50);
/// The attempts of a write whose blob the collection takes before its op
/// commits, or whose blob was sealed under a key generation a retirement
/// took meanwhile.
const WRITE_ATTEMPTS: u32 = 3;

/// The run from which a loop waits for the key generations it has not seen
/// yet ([`Running::wait_for_keys`]). The first child starts on a new store,
/// which rotates only after [`CHILD_ROTATION_SEALS`]; it is not killed before
/// it is ready, so that the next one rotates at once.
const KEYS_FROM_RUN: u64 = 1;

/// One run in this many tears a write.
const TEAR_EVERY: u64 = 3;
const _: () = assert!(KEYS_FROM_RUN % TEAR_EVERY != TEAR_EVERY - 1);
// The first run waits for what a torn write would stop.
const _: () = assert!(TEAR_EVERY > 1);
/// The armed write to a WAL is drawn among this many first WAL writes of
/// the child.
const TEAR_WITHIN_WRITES: u64 = 300;
/// The armed write to a database file is drawn among this many first such
/// writes: a child writes its database files only when a checkpoint runs,
/// at its start after a kill and every so many commits.
const TEAR_WITHIN_DATABASE_WRITES: u64 = 8;
/// From this many armed children on, a loop has armed each role at least
/// twice and asserts that both tore a write.
const BOTH_ROLES_FROM_ARMED: u64 = 4;
/// How long the parent waits for an armed child to tear its write before
/// it kills it anyway.
const TEAR_WAIT: Duration = Duration::from_secs(120);
/// How long it waits for a child to start, or to do what the loop has not
/// seen yet.
const EVENT_WAIT: Duration = Duration::from_secs(120);

/// The accounts the child writes in.
const ACCOUNTS: u64 = 3;
/// The largest blob of the mixed writes.
const MAX_BLOB_BYTES: u64 = 256 * 1024;
/// The blob of each message of the large account: about the median mail
/// size of spike S1's workload, so 5 GB is some 50,000 messages.
const BUILD_BLOB_BYTES: u64 = 100_000;
/// The messages of one batch while building the large account.
const BUILD_BATCH: usize = 50;
/// How long the large account may take to build: 5 GB built at some
/// 12 MB/s on a development machine (about 7 minutes), with room for a
/// hosted runner several times slower. The nightly job's timeout is set
/// above this wait plus the forced-kill loop.
const BUILD_WAIT: Duration = Duration::from_secs(90 * 60);
/// One kill in this many writes on the nearly full file system.
const NEAR_FULL_EVERY: u64 = 4;
/// The free space below which the nearly full store starts over: its own
/// growth would otherwise leave no room to fail in.
const NEAR_FULL_RESET_BYTES: u64 = 16 * 1024 * 1024;
const FILL_BLOCK: usize = 1024 * 1024;

/// A splitmix64 generator: the test needs reproducible draws, not
/// cryptographic ones.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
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

    fn millis(&mut self, bound: u64) -> Duration {
        Duration::from_millis(self.below(bound))
    }
}

/// A plaintext of `length` bytes drawn from `seed`: the same pair gives the
/// same content, hence the same blob id in one account.
#[derive(Clone, Copy)]
struct Content {
    seed: u64,
    length: u64,
}

impl Content {
    fn reader(self) -> ContentReader {
        ContentReader {
            rng: Rng(self.seed),
            left: self.length,
        }
    }
}

struct ContentReader {
    rng: Rng,
    left: u64,
}

impl Read for ContentReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = buffer
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        for chunk in buffer[..count].chunks_mut(8) {
            let bytes = self.rng.next().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        self.left -= count as u64;
        Ok(count)
    }
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("account numbers start at 1"))
}

fn registry() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Beta>()
            .family::<Delta>()
            .family::<Epsilon>()
            .family::<Eta>()
            .family::<Zeta>()
            .build()
            .expect("the owners register"),
    )
}

/// The handlers of the cross-store flows.
fn intents() -> Arc<IntentRegistry> {
    Arc::new(
        IntentRegistry::builder()
            .handler(GlobalNotes)
            .handler(QueueNotes)
            .build()
            .expect("one handler per kind"),
    )
}

/// Opens the data directory `data` with this binary's registries, which
/// runs the startup sweep.
async fn open_store(data: PathBuf, keys: Arc<MasterKeys>) -> Result<Store, StoreError> {
    Store::open_with_intents(data, keys, registry(), intents(), common::clock()).await
}

fn now_unix_ms() -> i64 {
    SystemClock.now_unix_ms()
}

/// The monotonic reading the timings and timeouts use.
fn monotonic() -> Duration {
    SystemClock.monotonic()
}

fn batch() -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::System, now_unix_ms())
}

fn count(variable: &str, default: u64) -> u64 {
    std::env::var(variable).map_or(default, |value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("{variable} must be a number, not {value:?}"))
    })
}

fn seed() -> u64 {
    std::env::var(SEED).map_or_else(
        |_| now_unix_ms() as u64 ^ u64::from(std::process::id()) << 40,
        |value| value.parse().expect("the seed is a number"),
    )
}

fn databases() -> impl Iterator<Item = DatabaseName> {
    [DatabaseName::Global, DatabaseName::Queue]
        .into_iter()
        .chain((1..=ACCOUNTS).map(|number| DatabaseName::Account(account(number))))
}

/// A cross-store flow of the child: the note `text` started in `home` with
/// its intent, then fanned out to `accounts` and, when `server` is set, to
/// the other server database.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Flow {
    home: IntentHome,
    text: String,
    accounts: Vec<u64>,
    server: bool,
}

impl Flow {
    /// A flow to one or several accounts, its text unique to the draw.
    fn draw(rng: &mut Rng) -> Self {
        let home = if rng.below(2) == 0 {
            IntentHome::Global
        } else {
            IntentHome::Queue
        };
        let text = format!("flow-{:016x}", rng.next());
        let mut accounts: Vec<u64> = (1..=ACCOUNTS).filter(|_| rng.below(2) == 0).collect();
        if accounts.is_empty() {
            accounts.push(1 + rng.below(ACCOUNTS));
        }
        let server = rng.below(2) == 0;
        Self {
            home,
            text,
            accounts,
            server,
        }
    }

    fn kind(&self) -> IntentKind {
        match self.home {
            IntentHome::Global => IntentKind::TEST_GLOBAL_NOTES,
            IntentHome::Queue => IntentKind::TEST_QUEUE_NOTES,
        }
    }

    fn fan_out(&self) -> NoteFanOut {
        NoteFanOut {
            text: self.text.clone(),
            accounts: self
                .accounts
                .iter()
                .map(|&number| account(number))
                .collect(),
            server: self.server,
            home: false,
        }
    }

    /// The op starting the flow in its home.
    fn home_note(&self) -> BetaOp {
        let note = Note {
            text: self.text.clone(),
        };
        match self.home {
            IntentHome::Global => BetaOp::AddNote(note),
            IntentHome::Queue => BetaOp::QueueNote(note),
        }
    }

    /// The databases its follow-ups write to.
    fn targets(&self) -> Vec<DatabaseName> {
        let server = match self.home {
            IntentHome::Global => DatabaseName::Queue,
            IntentHome::Queue => DatabaseName::Global,
        };
        self.accounts
            .iter()
            .map(|&number| DatabaseName::Account(account(number)))
            .chain(self.server.then_some(server))
            .collect()
    }

    /// Its side channel fields: home, text, accounts, server.
    fn line(&self) -> String {
        let home = match self.home {
            IntentHome::Global => "g",
            IntentHome::Queue => "q",
        };
        let accounts: Vec<String> = self.accounts.iter().map(u64::to_string).collect();
        format!(
            "{home} {} {} {}",
            self.text,
            accounts.join(","),
            u8::from(self.server)
        )
    }

    /// The flow `line` wrote, from its fields.
    fn parse(fields: &[&str]) -> Option<Self> {
        let [home, text, accounts, server] = fields else {
            return None;
        };
        let home = match *home {
            "g" => IntentHome::Global,
            "q" => IntentHome::Queue,
            _ => return None,
        };
        let accounts = accounts
            .split(',')
            .map(str::parse)
            .collect::<Result<Vec<u64>, _>>()
            .ok()?;
        let server = match *server {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        Some(Self {
            home,
            text: (*text).to_owned(),
            accounts,
            server,
        })
    }
}

/// The id `prepare` gave the row the first op of `committed` added.
fn added_row(committed: &Committed) -> RowId {
    match committed.op::<Eta>(0) {
        Some(EtaOp::StoreMessage(AddRow { id: Some(id), .. }))
        | Some(EtaOp::QueueEntry(AddRow { id: Some(id), .. })) => *id,
        other => panic!("the first op adds a row: {other:?}"),
    }
}

// The child

/// What a child acknowledged in its own life, for its removals.
#[derive(Default)]
struct Life {
    contents: BTreeMap<u64, Vec<Content>>,
    messages: Vec<(u64, RowId)>,
    queue: Vec<RowId>,
    /// Whether Shadow mode is known to be on.
    shadow: bool,
}

/// The side channel: one line per acknowledged write, fsynced before the
/// next write starts.
struct Acks(File);

impl Acks {
    fn record(&mut self, line: &str) {
        writeln!(self.0, "{line}").expect("acknowledgement written");
        self.0.sync_data().expect("acknowledgement synced");
    }
}

#[test]
fn child_process() {
    let Ok(_role) = std::env::var(CHILD) else {
        return;
    };
    let path = |name| PathBuf::from(std::env::var_os(name).expect("child setting"));
    let keys = MasterKeys::load(
        Some(&path(CHILD_CREDENTIALS)),
        &tabellarius_crypto::CredentialName::default(),
    )
    .expect("child KEKs load");
    let seed: u64 = std::env::var(CHILD_SEED)
        .expect("child seed")
        .parse()
        .expect("seed");
    let near_full = std::env::var_os(CHILD_NEAR_FULL).is_some();
    if let Ok(tear) = std::env::var(CHILD_TEAR) {
        let mut numbers = tear
            .split(' ')
            .map(|number| number.parse::<u64>().expect("tear"));
        let nth = NonZeroU64::new(numbers.next().expect("nth write")).expect("non-zero");
        let kept = numbers.next().expect("kept bytes");
        let role = role_of_code(numbers.next().expect("role"));
        tear_write(nth, kept, role, |role| {
            print_line(&format!("{CHILD_TORN} {}", role_code(role)));
        });
    }
    let runtime = common::runtime();
    let opened = runtime.block_on(open_store(path(CHILD_DATA), Arc::new(keys)));
    let store = match opened {
        Ok(store) => Arc::new(store),
        Err(error) => {
            report(near_full, &error);
            return;
        }
    };
    for failed in &store.intent_sweep().failed {
        report(near_full, failed);
    }
    print_line(READY);
    let mut acks = Acks(
        OpenOptions::new()
            .append(true)
            .open(path(CHILD_ACKS))
            .expect("side channel"),
    );
    let mut rng = Rng(seed);
    let mut life = Life::default();
    if let Ok(bytes) = std::env::var(CHILD_BUILD_BYTES) {
        let bytes: u64 = bytes.parse().expect("build bytes");
        runtime.block_on(build(&store, &mut rng, &mut acks, bytes));
        print_line(BUILT);
    }
    let maintainer = Arc::clone(&store);
    std::thread::spawn(move || {
        let runtime = common::runtime();
        loop {
            let maintained = runtime.block_on(maintainer.maintain_for_tests(
                &NoAlerts,
                CHILD_ROTATION_SEALS,
                CHILD_GRACE,
                CHILD_MIN_INTERVAL,
            ));
            match maintained {
                Ok(maintained) => {
                    if maintained.blob_files_deleted > 0 {
                        let deleted = maintained.blob_files_deleted;
                        print_line(&format!("{CHILD_COLLECTED}{deleted}"));
                    }
                    let added = maintained.server_dek_rotations.len()
                        + maintained.account_dek_rotations.len();
                    let retired = maintained.retired_server_deks.len()
                        + maintained.retired_account_deks.len();
                    if added + retired > 0 {
                        print_line(&format!("{CHILD_KEYS}{added} {retired}"));
                    }
                    for failure in &maintained.failures {
                        report(near_full, &failure.error);
                    }
                }
                Err(error) => report(near_full, &error),
            }
            std::thread::sleep(CHILD_MAINTENANCE_PAUSE);
        }
    });
    loop {
        if let Err(error) = runtime.block_on(write_once(&store, &mut rng, &mut life, &mut acks)) {
            report(near_full, &error);
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn print_line(line: &str) {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}").expect("line printed");
    stdout.flush().expect("flush");
}

/// Reports a failure of the child: on a nearly full file system one caused
/// by the lack of space is the point; any other fails the test.
fn report(near_full: bool, error: &(dyn std::error::Error + 'static)) {
    let marker = if near_full && storage_full(error) {
        CHILD_REFUSED
    } else {
        CHILD_ERROR
    };
    print_line(&format!("{marker}{error}"));
}

/// `error` and the errors of its source chain, outermost first.
fn chain<'e>(
    error: &'e (dyn std::error::Error + 'static),
) -> impl Iterator<Item = &'e (dyn std::error::Error + 'static)> {
    std::iter::successors(Some(error), |current| current.source())
}

/// Whether the lack of space caused `error`: an I/O error of that kind, or
/// SQLite's full-database code, anywhere in its chain.
fn storage_full(error: &(dyn std::error::Error + 'static)) -> bool {
    for current in chain(error) {
        if current
            .downcast_ref::<io::Error>()
            .is_some_and(|io_error| io_error.kind() == io::ErrorKind::StorageFull)
        {
            return true;
        }
        let sqlite = match current.downcast_ref::<VfsError>() {
            Some(VfsError::Sqlite(sqlite)) => Some(sqlite),
            _ => current.downcast_ref::<rusqlite::Error>(),
        };
        if let Some(rusqlite::Error::SqliteFailure(failure, _)) = sqlite
            && failure.code == rusqlite::ErrorCode::DiskFull
        {
            return true;
        }
    }
    false
}

/// Whether the blob an op named was collected before the op committed:
/// the write is made again.
fn blob_collected_meanwhile(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::BlobRefused {
            refusal: BlobRefusal::Missing { .. },
            ..
        }
    )
}

/// Whether a blob was sealed under a key generation a retirement took
/// before the blob was published: the write is made again, under the
/// newest generation.
fn blob_key_retired_meanwhile(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::AccountBlobKeyRetired { .. } | StoreError::QueueBlobKeyRetired { .. }
    )
}

/// Writes messages into account 1, a batch at a time, until their blobs
/// hold `bytes`.
async fn build(store: &Store, rng: &mut Rng, acks: &mut Acks, bytes: u64) {
    let mut written = 0;
    while written < bytes {
        let mut blobs = Vec::with_capacity(BUILD_BATCH);
        let mut batch = batch();
        for _ in 0..BUILD_BATCH {
            let content = Content {
                seed: rng.next(),
                length: BUILD_BLOB_BYTES,
            };
            let blob = store
                .write_account_blob(account(1), content.reader())
                .await
                .expect("blob of the large account");
            batch.push::<Eta>(EtaOp::StoreMessage(AddRow {
                id: None,
                blob: blob.id.to_string(),
            }));
            blobs.push(blob.id);
        }
        let committed = store
            .submit(DatabaseName::Account(account(1)), batch)
            .await
            .expect("messages of the large account");
        for (index, blob) in blobs.iter().enumerate() {
            let Some(EtaOp::StoreMessage(AddRow { id: Some(row), .. })) =
                committed.op::<Eta>(index)
            else {
                panic!("op {index} adds a message");
            };
            acks.record(&format!("m 1 {} {blob}", row.sql()));
        }
        written += BUILD_BLOB_BYTES * BUILD_BATCH as u64;
    }
}

/// One write of the mix, acknowledged once it commits.
async fn write_once(
    store: &Store,
    rng: &mut Rng,
    life: &mut Life,
    acks: &mut Acks,
) -> Result<(), StoreError> {
    match rng.below(14) {
        0..=3 => {
            let number = 1 + rng.below(ACCOUNTS);
            let earlier = life.contents.entry(number).or_default();
            // Some writes repeat a content stored already: deduplicated.
            let content = if !earlier.is_empty() && rng.below(6) == 0 {
                earlier[rng.below(earlier.len() as u64) as usize]
            } else {
                let content = Content {
                    seed: rng.next(),
                    length: rng.below(MAX_BLOB_BYTES + 1),
                };
                earlier.push(content);
                content
            };
            let mut attempts = 1;
            let (blob, committed) = loop {
                let blob = match store
                    .write_account_blob(account(number), content.reader())
                    .await
                {
                    Ok(blob) => blob,
                    Err(error)
                        if blob_key_retired_meanwhile(&error) && attempts < WRITE_ATTEMPTS =>
                    {
                        attempts += 1;
                        print_line(CHILD_RETRIED);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let mut batch = batch();
                batch.push::<Eta>(EtaOp::StoreMessage(AddRow {
                    id: None,
                    blob: blob.id.to_string(),
                }));
                match store
                    .submit(DatabaseName::Account(account(number)), batch)
                    .await
                {
                    Ok(committed) => break (blob, committed),
                    Err(error) if blob_collected_meanwhile(&error) && attempts < WRITE_ATTEMPTS => {
                        attempts += 1;
                        print_line(CHILD_RETRIED);
                    }
                    Err(error) => return Err(error),
                }
            };
            let row = added_row(&committed);
            acks.record(&format!("m {number} {} {}", row.sql(), blob.id));
            life.messages.push((number, row));
        }
        4 | 5 => {
            let content = Content {
                seed: rng.next(),
                length: rng.below(MAX_BLOB_BYTES + 1),
            };
            let mut attempts = 1;
            let (blob, committed) = loop {
                let blob = match store.write_queue_blob(content.reader()).await {
                    Ok(blob) => blob,
                    Err(error)
                        if blob_key_retired_meanwhile(&error) && attempts < WRITE_ATTEMPTS =>
                    {
                        attempts += 1;
                        print_line(CHILD_RETRIED);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let mut batch = batch();
                batch.push::<Eta>(EtaOp::QueueEntry(AddRow {
                    id: None,
                    blob: blob.id.to_string(),
                }));
                match store.submit(DatabaseName::Queue, batch).await {
                    Ok(committed) => break (blob, committed),
                    Err(error) if blob_collected_meanwhile(&error) && attempts < WRITE_ATTEMPTS => {
                        attempts += 1;
                        print_line(CHILD_RETRIED);
                    }
                    Err(error) => return Err(error),
                }
            };
            let row = added_row(&committed);
            acks.record(&format!("q {} {}", row.sql(), blob.id));
            life.queue.push(row);
        }
        6 if !life.messages.is_empty() => {
            let (number, row) = life
                .messages
                .swap_remove(rng.below(life.messages.len() as u64) as usize);
            // Committed but not acknowledged when the kill lands between
            // the two: the parent then accepts the row present or absent.
            acks.record(&format!("?r {number} {}", row.sql()));
            let mut batch = batch();
            batch.push::<Eta>(EtaOp::RemoveMessage(RemoveRow { id: row }));
            store
                .submit(DatabaseName::Account(account(number)), batch)
                .await?;
            acks.record(&format!("r {number} {}", row.sql()));
        }
        7 if !life.queue.is_empty() => {
            let row = life
                .queue
                .swap_remove(rng.below(life.queue.len() as u64) as usize);
            acks.record(&format!("?d {}", row.sql()));
            let mut batch = batch();
            batch.push::<Eta>(EtaOp::DequeueEntry(RemoveRow { id: row }));
            store.submit(DatabaseName::Queue, batch).await?;
            acks.record(&format!("d {}", row.sql()));
        }
        8 | 9 => {
            let flow = Flow::draw(rng);
            let fan_out = flow.fan_out();
            let id = IntentId::new(flow.text.as_str()).expect("a valid intent id");
            // Committed but not acknowledged when the kill lands between
            // the two: the parent then accepts the flow complete or absent.
            acks.record(&format!("?i {}", flow.line()));
            let mut batch = batch();
            batch.push::<Beta>(flow.home_note());
            match flow.home {
                IntentHome::Global => {
                    store
                        .start_intent::<GlobalNotes>(id.clone(), &fan_out, batch)
                        .await?
                }
                IntentHome::Queue => {
                    store
                        .start_intent::<QueueNotes>(id.clone(), &fan_out, batch)
                        .await?
                }
            };
            acks.record(&format!("i {}", flow.line()));
            store.run_intent(flow.kind(), &id).await?;
        }
        10 | 11 => write_to_the_sample(store, rng, life, acks).await?,
        _ => {
            let mut batch = batch();
            batch.push::<Delta>(delta::create_folder("folder"));
            batch.push::<Epsilon>(epsilon::append_entry("an entry of the journal"));
            epsilon::derive_words(&mut batch);
            let committed = store.submit(DatabaseName::Global, batch).await?;
            let folder = delta::created_folder(&committed, 0).expect("folder created");
            let (entry, _) = epsilon::appended_entry(&committed, 1).expect("entry appended");
            acks.record(&format!("g {} {}", folder.sql(), entry.sql()));
        }
    }
    Ok(())
}

/// Begins Shadow mode when it is not on, then keeps a message in its sample
/// or, now and then, ends it.
async fn write_to_the_sample(
    store: &Store,
    rng: &mut Rng,
    life: &mut Life,
    acks: &mut Acks,
) -> Result<(), StoreError> {
    if !life.shadow {
        acks.record("?b");
        let actor = Actor::new(Principal::System);
        let begun = store
            .begin_shadow(actor, Origin::System, now_unix_ms())
            .await?;
        acks.record(match begun {
            ShadowBegun::Now => "b new",
            ShadowBegun::Before | ShadowBegun::Cut => "b old",
        });
        life.shadow = true;
    }
    if rng.below(6) == 0 {
        // Until it is acknowledged, or when it fails, a new beginning tells.
        life.shadow = false;
        let text = format!("shadow-{:016x}", rng.next());
        acks.record(&format!("?e {text}"));
        let note = Note { text: text.clone() };
        let ending = store.stop_shadow().await?;
        let mut batch = batch();
        batch.push::<Beta>(BetaOp::AddNote(note));
        let ended = store.end_shadow(ending, batch).await?;
        if let Some(left) = ended.files_left {
            return Err(left);
        }
        acks.record(&format!("e {text}"));
        print_line(CHILD_SHADOW_ENDED);
        return Ok(());
    }
    // Nothing is opened to read no byte.
    let content = Content {
        seed: rng.next(),
        length: 1 + rng.below(MAX_BLOB_BYTES),
    };
    let blob = store.write_shadow_blob(content.reader()).await?.id;
    let sql = format!("INSERT INTO {ZETA_SAMPLES} (blob) VALUES (?1)");
    let row = blob.to_string();
    let write = store.write_shadow::<Zeta, _>(move |tx| Ok(tx.execute(&sql, [row])?));
    write.await?;
    // The grace of this child is short enough for its collection to take the
    // blob before the row is there: such a write is not acknowledged.
    match read_shadow_blob(store, blob, content.length).await {
        Ok(()) => acks.record(&format!("s {blob} {}", content.length)),
        Err(StoreError::Blob {
            source: BlobError::Io(source),
            ..
        }) if source.kind() == io::ErrorKind::NotFound => print_line(CHILD_RETRIED),
        Err(error) => return Err(error),
    }
    Ok(())
}

/// Reads the blob `id` of the sample to its end, which each of its chunks
/// authenticates on the way.
async fn read_shadow_blob(store: &Store, id: BlobId, length: u64) -> Result<(), StoreError> {
    let read = store.look_at_shadow_blob(id, length, (), |bytes, ()| {
        let mut position = 0;
        while position < bytes.size() {
            position += bytes.at(position)?.len() as u64;
        }
        Ok(())
    });
    read.await
}

// The parent

/// A child process and the lines it prints.
struct Running {
    child: Child,
    lines: Receiver<String>,
    errors: Vec<String>,
    refused: Vec<String>,
    retried: u64,
    collected: u64,
    keys: KeyGenerations,
    torn: bool,
    torn_role: Option<FileRole>,
}

/// The write a child tears: the role of the files it is written to, its
/// rank among the child's writes to such files, and the draw of the bytes
/// it keeps.
#[derive(Clone, Copy)]
struct Tear {
    role: FileRole,
    nth: u64,
    kept: u64,
}

impl Tear {
    /// The tear of `run`, in one run of [`TEAR_EVERY`], to the database
    /// files and to the WALs in turn.
    fn of_run(run: u64, rng: &mut Rng) -> Option<Self> {
        (run % TEAR_EVERY == TEAR_EVERY - 1).then(|| {
            let (role, within) = if (run / TEAR_EVERY).is_multiple_of(2) {
                (FileRole::Wal, TEAR_WITHIN_WRITES)
            } else {
                (FileRole::Database, TEAR_WITHIN_DATABASE_WRITES)
            };
            Self {
                role,
                nth: 1 + rng.below(within),
                kept: rng.next(),
            }
        })
    }
}

fn role_code(role: FileRole) -> u64 {
    match role {
        FileRole::Database => 0,
        FileRole::Wal => 1,
    }
}

fn role_of_code(code: u64) -> FileRole {
    if code == 0 {
        FileRole::Database
    } else {
        FileRole::Wal
    }
}

/// The tears of one loop: the children armed, and the writes torn by
/// role.
#[derive(Default)]
struct Tears {
    armed: u64,
    database: u64,
    wal: u64,
}

impl Tears {
    fn arm(&mut self, tear: Option<Tear>) {
        self.armed += u64::from(tear.is_some());
    }

    fn count(&mut self, torn: Option<FileRole>) {
        match torn {
            Some(FileRole::Database) => self.database += 1,
            Some(FileRole::Wal) => self.wal += 1,
            None => {}
        }
    }

    fn summary(&self) -> String {
        format!(
            "{} of {} armed children tore a write ({} to a database file, {} to a WAL)",
            self.database + self.wal,
            self.armed,
            self.database,
            self.wal
        )
    }

    /// At least half the armed children tore their write, and, from
    /// [`BOTH_ROLES_FROM_ARMED`] armed on, writes of both roles were torn.
    fn check(&self) {
        let torn = self.database + self.wal;
        assert!(
            torn * 2 >= self.armed,
            "fewer than half the armed children tore a write: {}",
            self.summary()
        );
        assert!(
            self.armed < BOTH_ROLES_FROM_ARMED || (self.database > 0 && self.wal > 0),
            "a role was never torn: {}",
            self.summary()
        );
    }
}

impl Running {
    fn start(
        subject: &Subject,
        credentials: &Path,
        seed: u64,
        near_full: bool,
        tear: Option<Tear>,
    ) -> Self {
        let mut command = Command::new(std::env::current_exe().expect("test binary"));
        command
            .args([
                "--exact",
                "child_process",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "writer")
            .env(CHILD_DATA, &subject.data)
            .env(CHILD_CREDENTIALS, credentials)
            .env(CHILD_ACKS, &subject.acks)
            .env(CHILD_SEED, seed.to_string())
            .stdout(Stdio::piped());
        if near_full {
            command.env(CHILD_NEAR_FULL, "1");
        }
        if let Some(bytes) = subject.build_bytes {
            command.env(CHILD_BUILD_BYTES, bytes.to_string());
        }
        if let Some(Tear { role, nth, kept }) = tear {
            command.env(CHILD_TEAR, format!("{nth} {kept} {}", role_code(role)));
        }
        let mut child = command.spawn().expect("child started");
        let stdout = child.stdout.take().expect("child stdout");
        let (sender, lines) = mpsc::channel();
        // Drained to the end, so the child never blocks on a full pipe.
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            errors: Vec::new(),
            refused: Vec::new(),
            retried: 0,
            collected: 0,
            keys: KeyGenerations::default(),
            torn: false,
            torn_role: None,
        }
    }

    /// Waits until the child prints `marker`; false when it does not
    /// within `timeout`, exits first, or tears a write first (its writes
    /// stop there).
    fn wait_for(&mut self, marker: &str, timeout: Duration) -> bool {
        let deadline = monotonic() + timeout;
        loop {
            let left = deadline.saturating_sub(monotonic());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.contains(marker) => {
                    self.keep_failure(&line);
                    return true;
                }
                Ok(line) => {
                    self.keep_failure(&line);
                    if self.torn {
                        return false;
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return false,
            }
        }
    }

    /// Lets the child run until its maintenance added and retired key
    /// generations, those counted in `before` included: how fast the machine
    /// is decides whether a random moment comes after that.
    fn wait_for_keys(&mut self, before: KeyGenerations) {
        while !(before + self.keys).has_both() {
            assert!(
                self.wait_for(CHILD_KEYS, EVENT_WAIT),
                "the maintenance changed no key generation: {:?}",
                self.errors
            );
        }
    }

    /// Lets the child run until it ended a Shadow mode: no loop is too short to
    /// have one.
    fn wait_for_a_shadow_end(&mut self) {
        assert!(
            self.wait_for(CHILD_SHADOW_ENDED, EVENT_WAIT),
            "no Shadow mode ended: {:?}",
            self.errors
        );
    }

    /// Lets a child that is to tear a write run until it does, or for
    /// `otherwise` when it is not.
    fn run_on(&mut self, tear: Option<Tear>, otherwise: Duration) {
        if tear.is_none() {
            std::thread::sleep(otherwise);
        } else if !self.torn {
            self.wait_for(CHILD_TORN, TEAR_WAIT);
        }
    }

    fn keep_failure(&mut self, line: &str) {
        if let Some((_, role)) = line.split_once(CHILD_TORN) {
            self.torn = true;
            self.torn_role = Some(role_of_code(role.trim().parse().expect("torn role")));
        } else if let Some((_, error)) = line.split_once(CHILD_ERROR) {
            self.errors.push(error.to_owned());
        } else if let Some((_, error)) = line.split_once(CHILD_REFUSED) {
            self.refused.push(error.to_owned());
        } else if line.contains(CHILD_RETRIED) {
            self.retried += 1;
        } else if let Some((_, deleted)) = line.split_once(CHILD_COLLECTED) {
            self.collected += deleted.trim().parse::<u64>().unwrap_or(0);
        } else if let Some((_, keys)) = line.split_once(CHILD_KEYS) {
            let mut numbers = keys.split(' ').map(|number| number.parse().unwrap_or(0));
            self.keys.added += numbers.next().unwrap_or(0);
            self.keys.retired += numbers.next().unwrap_or(0);
        }
    }

    /// SIGKILL, then what the child reported.
    fn kill(mut self) -> Ended {
        self.child.kill().expect("killed");
        self.child.wait().expect("reaped");
        while let Ok(line) = self.lines.recv() {
            self.keep_failure(&line);
        }
        Ended {
            errors: self.errors,
            refused: self.refused,
            retried: self.retried,
            collected: self.collected,
            keys: self.keys,
            torn_role: self.torn_role,
        }
    }
}

/// The key generations the maintenance of children added and retired.
#[derive(Clone, Copy, Debug, Default)]
struct KeyGenerations {
    added: u64,
    retired: u64,
}

impl KeyGenerations {
    fn has_both(self) -> bool {
        self.added > 0 && self.retired > 0
    }
}

impl Add for KeyGenerations {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            added: self.added + other.added,
            retired: self.retired + other.retired,
        }
    }
}

/// What a killed child reported: its errors, the writes and starts the
/// nearly full file system refused, the writes it made again after the
/// collection took their blob or a retirement their key, the files its
/// collection deleted, the key generations its maintenance added and
/// retired, and the kind of file it tore a write to.
struct Ended {
    errors: Vec<String>,
    refused: Vec<String>,
    retried: u64,
    collected: u64,
    keys: KeyGenerations,
    torn_role: Option<FileRole>,
}

/// What a row of the side channel says about one row of a table.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Expected {
    /// Acknowledged, naming this blob.
    Present(String),
    /// A removal started and may have committed.
    Either,
    /// Removed and acknowledged.
    Absent,
}

/// What the side channel says of Shadow mode.
#[derive(Default)]
struct ShadowSeen {
    /// Whether it is on; `None` when a beginning or an end may have committed.
    on: Option<bool>,
    /// The blobs of the sample with their lengths, when it is on.
    blobs: BTreeMap<String, u64>,
    /// The note of an end that began and was not acknowledged.
    ending: Option<String>,
    /// Whether a beginning, not acknowledged either, came after `ending`.
    begun_since: bool,
    /// The notes of those that ended.
    ended: Vec<String>,
}

impl ShadowSeen {
    fn see(&mut self, line: &str) {
        match line.split(' ').collect::<Vec<_>>()[..] {
            // One that is on stays so.
            ["?b"] if self.on != Some(true) => {
                self.on = None;
                self.begun_since = true;
            }
            ["?b"] => {}
            ["b", "new"] => {
                self.on = Some(true);
                self.blobs.clear();
                self.ended.extend(self.ending.take());
            }
            ["b", "old"] => {
                self.on = Some(true);
                self.ending = None;
            }
            ["s", blob, length] => {
                let length = length.parse().expect("a length");
                self.blobs.insert(blob.to_owned(), length);
            }
            ["?e", note] => {
                self.on = None;
                self.ending = Some(note.to_owned());
                self.begun_since = false;
            }
            ["e", note] => {
                self.on = Some(false);
                self.blobs.clear();
                self.ending = None;
                self.ended.push(note.to_owned());
            }
            _ => panic!("side channel line {line:?}"),
        }
    }

    /// Whether the end that was not acknowledged may have left its note or not
    /// (`has_note`), and the mode `on` or not. The key goes with the commit of the
    /// note, and another beginning has another key.
    fn may_end_so(&self, has_note: bool, on: bool) -> bool {
        has_note != on || (has_note && self.begun_since)
    }
}

/// Everything the side channel acknowledged.
#[derive(Default)]
struct Acknowledged {
    messages: BTreeMap<(u64, i64), Expected>,
    queue: BTreeMap<i64, Expected>,
    folders: Vec<i64>,
    entries: Vec<i64>,
    /// Each flow whose start began, by text, with whether its start was
    /// acknowledged.
    flows: BTreeMap<String, (Flow, bool)>,
    shadow: ShadowSeen,
    lines: u64,
}

impl Acknowledged {
    /// Reads the side channel at `path`, cutting off a line a kill left
    /// unfinished so the next child appends after a whole one.
    fn read(path: &Path) -> Self {
        let mut text = fs::read_to_string(path).expect("side channel");
        if let Some(end) = text.rfind('\n') {
            if end + 1 != text.len() {
                text.truncate(end + 1);
                OpenOptions::new()
                    .write(true)
                    .open(path)
                    .and_then(|file| file.set_len(text.len() as u64))
                    .expect("unfinished line cut");
            }
        } else if !text.is_empty() {
            text.clear();
            File::create(path).expect("unfinished line cut");
        }
        let mut acknowledged = Self::default();
        for line in text.lines() {
            acknowledged.lines += 1;
            let fields: Vec<&str> = line.split(' ').collect();
            let number = |index: usize| -> i64 {
                fields[index]
                    .parse()
                    .unwrap_or_else(|_| panic!("side channel line {line:?}"))
            };
            match fields[0] {
                "m" => {
                    acknowledged.messages.insert(
                        (number(1) as u64, number(2)),
                        Expected::Present(fields[3].to_owned()),
                    );
                }
                "?r" => {
                    acknowledged
                        .messages
                        .insert((number(1) as u64, number(2)), Expected::Either);
                }
                "r" => {
                    acknowledged
                        .messages
                        .insert((number(1) as u64, number(2)), Expected::Absent);
                }
                "q" => {
                    acknowledged
                        .queue
                        .insert(number(1), Expected::Present(fields[2].to_owned()));
                }
                "?d" => {
                    acknowledged.queue.insert(number(1), Expected::Either);
                }
                "d" => {
                    acknowledged.queue.insert(number(1), Expected::Absent);
                }
                "g" => {
                    acknowledged.folders.push(number(1));
                    acknowledged.entries.push(number(2));
                }
                "?i" | "i" => {
                    let flow = Flow::parse(&fields[1..])
                        .unwrap_or_else(|| panic!("side channel line {line:?}"));
                    acknowledged
                        .flows
                        .insert(flow.text.clone(), (flow, fields[0] == "i"));
                }
                _ => acknowledged.shadow.see(line),
            }
        }
        acknowledged
    }
}

/// What one check found.
#[derive(Default)]
struct Checked {
    open: Duration,
    acknowledged: u64,
    /// Temporary files left, collected by the check.
    temporary: u64,
    /// Blobs no row named, collected by the check.
    unreferenced: u64,
}

/// A data directory the child writes in, with its side channel.
struct Subject {
    data: PathBuf,
    acks: PathBuf,
    /// Blobs a check opened already: a blob file is never rewritten, so
    /// one that opened stays whole.
    opened: BTreeSet<String>,
    /// Set for the large account of the recovery measure.
    build_bytes: Option<u64>,
}

impl Subject {
    /// A fresh data directory at `data` with its accounts, and an empty
    /// side channel at `acks`.
    fn create(fixture: &common::Fixture, data: PathBuf, acks: PathBuf) -> Self {
        if data.exists() {
            fs::remove_dir_all(&data).expect("old data directory removed");
        }
        fs::create_dir_all(&data).expect("data directory");
        File::create(&acks).expect("side channel");
        let store = fixture
            .runtime
            .block_on(open_store(data.clone(), fixture.keys(&[1])))
            .expect("opened");
        for number in 1..=ACCOUNTS {
            let mut batch = batch();
            batch.push::<KeyringFamily>(
                store
                    .new_account_keys(account(number))
                    .expect("account keys"),
            );
            fixture
                .runtime
                .block_on(store.submit(DatabaseName::Global, batch))
                .expect("account created");
        }
        fixture.close(store);
        Self {
            data,
            acks,
            opened: BTreeSet::new(),
            build_bytes: None,
        }
    }

    /// Opens the store after a kill and checks it; panics naming `run` on
    /// the first problem. Blobs a row names are opened unless
    /// `open_blobs` is false. After a run on a nearly full file system, the
    /// startup sweep may leave a flow open for lack of space, as the child
    /// may.
    fn check(
        &mut self,
        fixture: &common::Fixture,
        run: u64,
        open_blobs: bool,
        near_full: bool,
    ) -> Checked {
        let acknowledged = Acknowledged::read(&self.acks);
        let started = monotonic();
        let store = fixture
            .runtime
            .block_on(open_store(self.data.clone(), fixture.keys(&[1])))
            .unwrap_or_else(|error| panic!("run {run}: the store does not open: {error}"));
        let open = monotonic() - started;
        let (left_open, failed): (Vec<_>, Vec<_>) = store
            .intent_sweep()
            .failed
            .iter()
            .partition(|failed| near_full && storage_full(*failed));
        assert!(
            failed.is_empty() && store.intent_sweep().unreported == 0,
            "run {run}: the startup sweep left intents open: {failed:?}"
        );
        let left_open: BTreeSet<String> = left_open
            .into_iter()
            .map(|failed| failed.id.to_string())
            .collect();
        let read = |name: DatabaseName, sql: &'static str| -> Vec<(i64, String)> {
            fixture
                .runtime
                .block_on(store.read(name, move |connection| {
                    connection
                        .prepare(sql)?
                        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                        .collect()
                }))
                .unwrap_or_else(|error| panic!("run {run}: {sql}: {error}"))
        };
        for name in databases() {
            let verdict = read(
                name,
                "SELECT 0, integrity_check FROM pragma_integrity_check",
            );
            assert_eq!(
                verdict,
                [(0, "ok".to_owned())],
                "run {run}: {name:?} fails its integrity check"
            );
        }

        let mut messages = BTreeMap::new();
        for number in 1..=ACCOUNTS {
            for (row, blob) in read(
                DatabaseName::Account(account(number)),
                "SELECT id, blob FROM eta_messages",
            ) {
                messages.insert((number, row), blob);
            }
        }
        let queue: BTreeMap<i64, String> = read(
            DatabaseName::Queue,
            "SELECT id, blob FROM eta_queue_entries",
        )
        .into_iter()
        .collect();
        let folders: BTreeSet<i64> =
            read(DatabaseName::Global, "SELECT id, name FROM delta_folders")
                .into_iter()
                .map(|(id, _)| id)
                .collect();
        let entries: BTreeSet<i64> =
            read(DatabaseName::Global, "SELECT id, text FROM epsilon_entries")
                .into_iter()
                .map(|(id, _)| id)
                .collect();

        for (key, expected) in &acknowledged.messages {
            check_row(run, MESSAGES, key, expected, messages.get(key));
        }
        for (key, expected) in &acknowledged.queue {
            check_row(run, QUEUE_ENTRIES, key, expected, queue.get(key));
        }
        for folder in &acknowledged.folders {
            assert!(
                folders.contains(folder),
                "run {run}: acknowledged folder {folder} lost"
            );
        }
        for entry in &acknowledged.entries {
            assert!(
                entries.contains(entry),
                "run {run}: acknowledged entry {entry} lost"
            );
        }
        self.check_flows(fixture, &store, run, &acknowledged, &left_open);
        self.check_shadow(fixture, &store, run, &acknowledged.shadow);

        let mut referenced = BTreeSet::new();
        for ((number, row), blob) in &messages {
            let path = self
                .account_blobs(*number)
                .join(&blob[..2])
                .join(&blob[2..4])
                .join(blob);
            assert!(
                path.is_file(),
                "run {run}: message {row} of account {number} names missing blob {blob}"
            );
            referenced.insert(path);
            if open_blobs && self.opened.insert(format!("{number}/{blob}")) {
                let id: BlobId = blob.parse().expect("a blob id");
                fixture
                    .runtime
                    .block_on(store.open_account_blob(account(*number), id, io::sink()))
                    .unwrap_or_else(|error| {
                        panic!("run {run}: blob {blob} does not open: {error}")
                    });
            }
        }
        for (row, blob) in &queue {
            let path = self.queue_blobs().join(blob);
            assert!(
                path.is_file(),
                "run {run}: queue entry {row} names missing blob {blob}"
            );
            referenced.insert(path);
            if open_blobs && self.opened.insert(blob.clone()) {
                let id: QueueBlobId = blob.parse().expect("a queue blob id");
                fixture
                    .runtime
                    .block_on(store.open_queue_blob(id, io::sink()))
                    .unwrap_or_else(|error| {
                        panic!("run {run}: queue blob {blob} does not open: {error}")
                    });
            }
        }
        let mut checked = Checked {
            open,
            acknowledged: acknowledged.lines,
            ..Checked::default()
        };
        let roots: Vec<(DatabaseName, PathBuf)> = (1..=ACCOUNTS)
            .map(|number| {
                (
                    DatabaseName::Account(account(number)),
                    self.account_blobs(number),
                )
            })
            .chain([(DatabaseName::Queue, self.queue_blobs())])
            .collect();
        for (name, root) in &roots {
            for file in files_under(root) {
                if referenced.contains(&file) {
                    continue;
                }
                let file_name = file
                    .file_name()
                    .and_then(|file_name| file_name.to_str())
                    .unwrap_or_default();
                if file_name.starts_with("tmp-") {
                    checked.temporary += 1;
                } else {
                    assert!(
                        file_name.parse::<BlobId>().is_ok()
                            || file_name.parse::<QueueBlobId>().is_ok(),
                        "run {run}: {} is neither a blob nor a temporary file",
                        file.display()
                    );
                    checked.unreferenced += 1;
                }
            }
            // The first pass marks, the second deletes: no grace, and no
            // interval between the two.
            for _ in 0..2 {
                fixture
                    .runtime
                    .block_on(store.collect_blobs_for_tests(*name, Duration::ZERO, Duration::ZERO))
                    .unwrap_or_else(|error| panic!("run {run}: collecting {name:?}: {error}"));
            }
            let left: BTreeSet<PathBuf> = files_under(root).into_iter().collect();
            let named: BTreeSet<PathBuf> = referenced
                .iter()
                .filter(|file| file.starts_with(root))
                .cloned()
                .collect();
            assert_eq!(
                left,
                named,
                "run {run}: the collection left in {} other files than the blobs rows name",
                root.display()
            );
        }
        fixture.close(store);
        checked
    }

    /// Checks that every flow whose start was acknowledged is complete,
    /// its note once in its home and once in each target, and that every
    /// other flow whose start began is that or wholly absent.
    fn check_flows(
        &self,
        fixture: &common::Fixture,
        store: &Store,
        run: u64,
        acknowledged: &Acknowledged,
        left_open: &BTreeSet<String>,
    ) {
        let mut notes: BTreeMap<DatabaseName, BTreeMap<String, i64>> = BTreeMap::new();
        for name in databases() {
            let sql = match name {
                DatabaseName::Global => "SELECT text, count(*) FROM beta_notes GROUP BY text",
                DatabaseName::Queue => "SELECT text, count(*) FROM beta_queue_notes GROUP BY text",
                DatabaseName::Account(_) => {
                    "SELECT text, count(*) FROM beta_account_notes GROUP BY text"
                }
                DatabaseName::Shadow => unreachable!("no note is in the sample"),
            };
            let counted = fixture
                .runtime
                .block_on(store.read(name, move |connection| {
                    connection
                        .prepare(sql)?
                        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                        .collect()
                }))
                .unwrap_or_else(|error| panic!("run {run}: {sql}: {error}"));
            notes.insert(name, counted);
        }
        let count = |name: DatabaseName, text: &str| {
            notes
                .get(&name)
                .and_then(|counted| counted.get(text))
                .copied()
                .unwrap_or(0)
        };
        for (text, (flow, started)) in &acknowledged.flows {
            let id = IntentId::new(text.as_str()).expect("a valid intent id");
            let record = fixture
                .runtime
                .block_on(store.intent(flow.kind(), &id))
                .unwrap_or_else(|error| panic!("run {run}: flow {text}: {error}"));
            let home = count(flow.home.database(), text);
            let targets: Vec<(DatabaseName, i64)> = flow
                .targets()
                .into_iter()
                .map(|target| (target, count(target, text)))
                .collect();
            let complete = home == 1
                && targets.iter().all(|&(_, notes)| notes == 1)
                && record.is_some_and(|record| record.completed_at_unix_ms.is_some());
            let absent =
                home == 0 && targets.iter().all(|&(_, notes)| notes == 0) && record.is_none();
            // Left open for lack of space: started, each follow-up applied
            // at most once.
            let pending = left_open.contains(text)
                && home == 1
                && targets.iter().all(|&(_, notes)| notes <= 1)
                && record.is_some_and(|record| record.completed_at_unix_ms.is_none());
            assert!(
                complete || pending || (!started && absent),
                "run {run}: flow {flow:?} (start acknowledged: {started}) left its note \
                 {home} times in its home, {targets:?} in its targets, intent {record:?}"
            );
        }
    }

    /// Checks that a Shadow mode that is on has what its sample was given,
    /// and that one that ended left its note and no file.
    fn check_shadow(&self, fixture: &common::Fixture, store: &Store, run: u64, seen: &ShadowSeen) {
        let on = fixture
            .runtime
            .block_on(store.has_shadow_sample())
            .unwrap_or_else(|error| panic!("run {run}: the key of the sample: {error}"));
        assert!(
            seen.on.is_none_or(|expected| expected == on),
            "run {run}: Shadow mode is on: {on}, against its acknowledgements"
        );
        let read = |name: DatabaseName, sql: String| -> BTreeSet<String> {
            fixture
                .runtime
                .block_on(store.read(name, move |connection| {
                    connection
                        .prepare(&sql)?
                        .query_map([], |row| row.get(0))?
                        .collect()
                }))
                .unwrap_or_else(|error| panic!("run {run}: {name}: {error}"))
        };
        let notes = read(
            DatabaseName::Global,
            "SELECT text FROM beta_notes WHERE text LIKE 'shadow-%'".to_owned(),
        );
        for note in &seen.ended {
            assert!(notes.contains(note), "run {run}: the note {note} is lost");
        }
        if let Some(note) = &seen.ending {
            let ended = notes.contains(note);
            assert!(
                seen.may_end_so(ended, on),
                "run {run}: note {ended}, mode on {on}"
            );
        }
        let directory = self.data.join("shadow");
        if !on {
            let left = files_under(&directory);
            assert!(left.is_empty(), "run {run}: the end left {left:?}");
            return;
        }
        let verdict = read(
            DatabaseName::Shadow,
            "SELECT integrity_check FROM pragma_integrity_check".to_owned(),
        );
        assert_eq!(verdict, BTreeSet::from(["ok".to_owned()]), "run {run}");
        let named = read(
            DatabaseName::Shadow,
            format!("SELECT blob FROM {ZETA_SAMPLES}"),
        );
        assert!(
            seen.blobs.keys().all(|blob| named.contains(blob)),
            "run {run}: the sample lost a row"
        );
        for _ in 0..2 {
            let name = DatabaseName::Shadow;
            fixture
                .runtime
                .block_on(store.collect_blobs_for_tests(name, Duration::ZERO, Duration::ZERO))
                .unwrap_or_else(|error| panic!("run {run}: collecting {name}: {error}"));
        }
        for (blob, length) in &seen.blobs {
            let id: BlobId = blob.parse().expect("a blob id");
            fixture
                .runtime
                .block_on(read_shadow_blob(store, id, *length))
                .unwrap_or_else(|error| panic!("run {run}: {blob} does not open: {error}"));
        }
        for file in files_under(&directory.join("blobs")) {
            let name = file.file_name().and_then(|name| name.to_str());
            assert!(
                name.is_some_and(|name| named.contains(name)),
                "run {run}: {} is named by no row",
                file.display()
            );
        }
    }

    fn account_blobs(&self, number: u64) -> PathBuf {
        self.data
            .join("accounts")
            .join(account(number).to_string())
            .join("blobs")
    }

    fn queue_blobs(&self) -> PathBuf {
        self.data.join("queue").join("blobs")
    }
}

fn check_row<K: std::fmt::Debug>(
    run: u64,
    table: &str,
    key: &K,
    expected: &Expected,
    found: Option<&String>,
) {
    match (expected, found) {
        (Expected::Present(blob), Some(stored)) => assert_eq!(
            blob, stored,
            "run {run}: {table} row {key:?} names another blob"
        ),
        (Expected::Present(_), None) => {
            panic!("run {run}: acknowledged {table} row {key:?} lost")
        }
        (Expected::Absent, Some(_)) => {
            panic!("run {run}: acknowledged removal of {table} row {key:?} lost")
        }
        (Expected::Absent, None) | (Expected::Either, _) => {}
    }
}

/// Every file under `root`, none when it does not exist yet.
fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let entry = entry.expect("directory entry");
            let path = entry.path();
            if entry.file_type().expect("file type").is_dir() {
                directories.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

/// The size of the files under `root`.
fn tree_bytes(root: &Path) -> u64 {
    files_under(root)
        .iter()
        .filter_map(|file| fs::metadata(file).ok())
        .map(|metadata| metadata.len())
        .sum()
}

/// A file filling the file system of `directory`.
struct Filler(PathBuf);

impl Filler {
    /// Fills the file system, then frees `slack` bytes; returns the filler
    /// and the free space there was before it.
    fn fill(directory: &Path, slack: u64) -> (Self, u64) {
        let path = directory.join("filler");
        let mut file = File::create(&path).expect("filler");
        let block = vec![0u8; FILL_BLOCK];
        let mut written = 0u64;
        loop {
            match file.write(&block) {
                Ok(0) => break,
                Ok(count) => written += count as u64,
                Err(error) if error.kind() == io::ErrorKind::StorageFull => break,
                Err(error) => panic!("filling failed: {error}"),
            }
        }
        file.set_len(written.saturating_sub(slack))
            .expect("slack freed");
        (Self(path), written)
    }

    fn remove(self) {
        fs::remove_file(&self.0).expect("filler removed");
    }
}

/// The directory for the nearly full runs on the size-capped file system
/// `variable` names; `None` when it names none and neither `required` nor
/// `CI` is set.
fn capped_fs(variable: &str, required: &str, name: &str) -> Option<PathBuf> {
    let Some(capped) = std::env::var_os(variable) else {
        let required = std::env::var_os(required).is_some() || std::env::var_os("CI").is_some();
        assert!(
            !required,
            "{variable} must name a size-capped file system: scripts/check.sh mounts one"
        );
        println!("{variable} is not set: no nearly full run on it");
        return None;
    };
    let directory = PathBuf::from(capped).join(format!("{name}-{}", std::process::id()));
    if directory.exists() {
        fs::remove_dir_all(&directory).expect("old directory removed");
    }
    fs::create_dir_all(&directory).expect("directory on the small file system");
    Some(directory)
}

/// Summary statistics of durations, in milliseconds.
fn summary(durations: &mut [Duration]) -> String {
    if durations.is_empty() {
        return "none".to_owned();
    }
    durations.sort();
    let at = |fraction: f64| {
        durations[((durations.len() - 1) as f64 * fraction) as usize].as_secs_f64() * 1000.0
    };
    format!(
        "median {:.1} ms, p95 {:.1} ms, max {:.1} ms",
        at(0.5),
        at(0.95),
        at(1.0)
    )
}

/// A size-capped file system of the nearly full runs, with the data
/// directory the child writes in there.
struct Capped {
    label: &'static str,
    directory: PathBuf,
    subject: Subject,
    runs: u64,
    /// The writes its children reported refused for lack of space.
    refusals: u64,
}

/// A kill after the commit of an end, then one after that of the next beginning, leave
/// both without their line: the note is there, and the mode that is on is another.
#[test]
fn an_end_and_a_beginning_that_nobody_acknowledged_may_both_have_been() {
    let may = |lines: &[&str]| {
        let mut seen = ShadowSeen::default();
        lines.iter().for_each(|line| seen.see(line));
        [(false, false), (false, true), (true, false), (true, true)]
            .map(|(has_note, on)| seen.may_end_so(has_note, on))
    };
    assert_eq!(may(&["b new", "?e x"]), [false, true, true, false]);
    assert_eq!(may(&["b new", "?e x", "?b"]), [false, true, true, true]);
    let again = ["?e x", "?b", "b new", "?e y"];
    assert_eq!(may(&again), [false, true, true, false]);
}

#[test]
#[ignore = "the nightly forced-kill loop: sh scripts/check.sh kills"]
fn forced_kills_lose_no_acknowledged_write_and_leave_no_row_without_its_blob() {
    let runs = count(KILLS, DEFAULT_KILLS).max(KEYS_FROM_RUN + 1);
    let seed = seed();
    println!("forced kills: {runs} runs, seed {seed} (replay with {SEED}={seed})");
    let fixture = common::Fixture::new("forced-kills");
    let credentials = fixture.credentials(&[1]);
    let mut roomy = Subject::create(&fixture, fixture.data(), fixture.root().join("roomy.acks"));
    let mut capped: Vec<Capped> = [
        ("tmpfs", SMALL_FS, REQUIRE_SMALL_FS),
        ("ext4", EXT4_FS, REQUIRE_EXT4_FS),
    ]
    .into_iter()
    .filter_map(|(label, variable, required)| {
        let directory = capped_fs(variable, required, "forced-kills")?;
        let subject = Subject::create(
            &fixture,
            directory.join("data"),
            fixture.root().join(format!("{label}.acks")),
        );
        Some(Capped {
            label,
            directory,
            subject,
            runs: 0,
            refusals: 0,
        })
    })
    .collect();
    let mut rng = Rng(seed);
    let mut opens = Vec::new();
    let (mut near_full_runs, mut early_kills, mut resets) = (0u64, 0u64, 0u64);
    let mut tears = Tears::default();
    let mut refused = Vec::new();
    let (mut temporary, mut unreferenced, mut retried, mut collected) = (0u64, 0u64, 0u64, 0u64);
    let mut keys = KeyGenerations::default();
    let started = monotonic();
    let least_runs = NEAR_FULL_EVERY * u64::try_from(capped.len()).expect("few");
    assert!(
        runs >= least_runs,
        "{KILLS}={runs} gives a capped file system no nearly full run: at least {least_runs}"
    );
    for run in 0..runs {
        let near_full = !capped.is_empty() && run % NEAR_FULL_EVERY == NEAR_FULL_EVERY - 1;
        let mut filler = None;
        let mut near_full_turn = None;
        let mut refused_nothing_yet = false;
        let subject = if near_full {
            let turn = usize::try_from(run / NEAR_FULL_EVERY).expect("run") % capped.len();
            near_full_turn = Some(turn);
            let target = &mut capped[turn];
            target.runs += 1;
            near_full_runs += 1;
            refused_nothing_yet = target.refusals == 0;
            let slack = rng.below(4 * MAX_BLOB_BYTES);
            let (mut placed, mut free) = Filler::fill(&target.directory, slack);
            if free < NEAR_FULL_RESET_BYTES {
                placed.remove();
                resets += 1;
                target.subject = Subject::create(
                    &fixture,
                    target.subject.data.clone(),
                    target.subject.acks.clone(),
                );
                (placed, free) = Filler::fill(&target.directory, slack);
                assert!(
                    free >= NEAR_FULL_RESET_BYTES,
                    "the {} file system must leave {NEAR_FULL_RESET_BYTES} bytes free to a \
                     fresh store",
                    target.label
                );
            }
            filler = Some(placed);
            &mut target.subject
        } else {
            &mut roomy
        };
        let tear = Tear::of_run(run, &mut rng);
        tears.arm(tear);
        let mut running = Running::start(subject, &credentials, rng.next(), near_full, tear);
        // Until a nearly full file system refused a write, its runs wait for
        // that: on a slow machine a random moment may always come before.
        let awaits_refusal = refused_nothing_yet && tear.is_none();
        // The same of the key generations, on the roomy one.
        let awaits_keys = run >= KEYS_FROM_RUN && !near_full && tear.is_none() && !keys.has_both();
        // One kill in four of the runs that tear nothing lands at a random
        // point of the start, recovery included; the others once the child
        // writes, or once it tore its write.
        if run >= KEYS_FROM_RUN
            && tear.is_none()
            && !awaits_refusal
            && !awaits_keys
            && rng.below(4) == 0
        {
            early_kills += 1;
            std::thread::sleep(rng.millis(300));
        } else {
            // A nearly full file system may refuse the start itself, for
            // lack of space only; a torn write may stop it.
            let ready = running.wait_for(READY, EVENT_WAIT);
            assert!(
                ready || running.torn || (near_full && !running.refused.is_empty()),
                "run {run}: the child never got ready: {:?}",
                running.errors
            );
            if awaits_refusal && running.refused.is_empty() {
                assert!(
                    running.wait_for(CHILD_REFUSED, EVENT_WAIT),
                    "run {run}: the nearly full file system refused no write: {:?}",
                    running.errors
                );
            }
            if awaits_keys {
                running.wait_for_keys(keys);
            }
            if run == 0 {
                running.wait_for_a_shadow_end();
            }
            running.run_on(tear, rng.millis(800));
        }
        let ended = running.kill();
        assert!(
            ended.errors.is_empty(),
            "run {run}: the child failed otherwise than for lack of space: {:?}",
            ended.errors
        );
        tears.count(ended.torn_role);
        let refused_now = u64::try_from(ended.refused.len()).expect("few");
        refused.extend(ended.refused);
        retried += ended.retried;
        collected += ended.collected;
        keys = keys + ended.keys;
        if let Some(filler) = filler {
            filler.remove();
        }
        let checked = subject.check(&fixture, run, true, near_full);
        opens.push(checked.open);
        temporary += checked.temporary;
        unreferenced += checked.unreferenced;
        if let Some(turn) = near_full_turn {
            capped[turn].refusals += refused_now;
        }
    }
    let roomy_acknowledged = Acknowledged::read(&roomy.acks);
    let roomy_acks = roomy_acknowledged.lines;
    let flows = roomy_acknowledged.flows.len();
    let unacknowledged_starts = roomy_acknowledged
        .flows
        .values()
        .filter(|(_, started)| !started)
        .count();
    let shadow_ends = roomy_acknowledged.shadow.ended.len();
    let near_full_acks: Vec<String> = capped
        .iter()
        .map(|target| {
            format!(
                "{} {} ({} runs, {} refusals)",
                Acknowledged::read(&target.subject.acks).lines,
                target.label,
                target.runs,
                target.refusals
            )
        })
        .collect();
    println!(
        "forced kills: {runs} runs in {:.1} s, {near_full_runs} on a nearly full file system \
         ({resets} store resets), {early_kills} during the start, {}; acknowledged writes held: {roomy_acks} roomy, nearly full: \
         {near_full_acks:?}; cross-store flows checked (roomy): \
         {flows}, {unacknowledged_starts} of them with an unacknowledged start; Shadow modes \
         ended (roomy): {shadow_ends}; files the \
         children's collection \
         deleted: {collected}; key generations the children's maintenance added: {}, \
         retired: {}; writes made again after the collection took their blob or a \
         retirement their key: {retried}; collected after a kill: {temporary} temporary \
         files, {unreferenced} blobs no row named; store open after a kill: {}; \
         writes refused for lack of space on the nearly full file systems: {} (first: {:?})",
        (monotonic() - started).as_secs_f64(),
        tears.summary(),
        keys.added,
        keys.retired,
        summary(&mut opens),
        refused.len(),
        refused.first()
    );
    assert!(
        roomy_acks > 0,
        "no write was acknowledged: the loop tested nothing"
    );
    assert!(shadow_ends > 0, "no Shadow mode ended");
    tears.check();
    for target in &capped {
        assert!(target.runs > 0, "no nearly full run on {}", target.label);
        assert!(
            target.refusals > 0,
            "the nearly full {} runs never refused a write: ENOSPC there went untested",
            target.label
        );
    }
    assert!(
        keys.has_both(),
        "the children's maintenance added {} and retired {} key generations: no rotation \
         was killed through",
        keys.added,
        keys.retired
    );
    for target in capped {
        let _ = fs::remove_dir_all(target.directory);
    }
}

#[test]
#[ignore = "the nightly 5 GB recovery measure: sh scripts/check.sh kills"]
fn the_recovery_time_of_a_large_account_is_reported() {
    let bytes = count(RECOVERY_BYTES, DEFAULT_RECOVERY_BYTES);
    let seed = seed();
    let fixture = common::Fixture::new("recovery");
    let credentials = fixture.credentials(&[1]);
    let mut subject = Subject::create(
        &fixture,
        fixture.data(),
        fixture.root().join("recovery.acks"),
    );
    subject.build_bytes = Some(bytes);
    let started = monotonic();
    let mut running = Running::start(&subject, &credentials, seed, false, None);
    let built = running.wait_for(BUILT, BUILD_WAIT);
    assert!(
        built,
        "the large account was not built: {:?}",
        running.errors
    );
    let build = monotonic() - started;
    let mut rng = Rng(seed);
    std::thread::sleep(Duration::from_millis(200) + rng.millis(800));
    let ended = running.kill();
    assert!(
        ended.errors.is_empty(),
        "the child failed to write: {:?}",
        ended.errors
    );
    let size = tree_bytes(&fixture.data());

    let started = monotonic();
    let store = fixture
        .runtime
        .block_on(open_store(fixture.data(), fixture.keys(&[1])))
        .expect("the store opens after the kill");
    let open = monotonic() - started;
    let started = monotonic();
    let messages: i64 = fixture
        .runtime
        .block_on(store.read(DatabaseName::Account(account(1)), |connection| {
            connection.query_row("SELECT count(*) FROM eta_messages", [], |row| row.get(0))
        }))
        .expect("the account opens after the kill");
    let account_open = monotonic() - started;
    fixture.close(store);
    println!(
        "recovery: an account of {messages} messages, {size} bytes on disk (built in {:.1} s), \
         killed during writes: store open {:.1} ms, account open and first read {:.1} ms",
        build.as_secs_f64(),
        open.as_secs_f64() * 1000.0,
        account_open.as_secs_f64() * 1000.0
    );
    let checked = subject.check(&fixture, 0, false, false);
    assert!(checked.acknowledged > 0);
}

#[test]
#[ignore = "the release-tier power-loss test: sh scripts/check.sh powerloss"]
fn power_cuts_lose_no_acknowledged_write_and_leave_no_row_without_its_blob() {
    let runs = count(POWER_CUTS, DEFAULT_POWER_CUTS).max(KEYS_FROM_RUN + 1);
    let seed = seed();
    println!("power cuts: {runs} runs, seed {seed} (replay with {SEED}={seed})");
    let fixture = common::Fixture::new("power-cuts");
    let credentials = fixture.credentials(&[1]);
    let mut lazy = LazyFs::start(fixture.root(), None);

    lazy.assert_that_cuts_lose_what_was_not_synced();

    let mut subject = Subject::create(
        &fixture,
        lazy.mount.join("data"),
        fixture.root().join("power.acks"),
    );
    lazy.cut_power();
    let mut rng = Rng(seed);
    let mut opens = Vec::new();
    let (mut temporary, mut unreferenced, mut retried, mut collected) = (0u64, 0u64, 0u64, 0u64);
    let mut keys = KeyGenerations::default();
    let mut tears = Tears::default();
    let started = monotonic();
    for run in 0..runs {
        let tear = Tear::of_run(run, &mut rng);
        tears.arm(tear);
        let mut running = Running::start(&subject, &credentials, rng.next(), false, tear);
        let ready = running.wait_for(READY, EVENT_WAIT);
        assert!(
            ready || running.torn,
            "run {run}: the child never got ready: {:?}",
            running.errors
        );
        if run >= KEYS_FROM_RUN && tear.is_none() {
            running.wait_for_keys(keys);
        }
        if run == 0 {
            running.wait_for_a_shadow_end();
        }
        running.run_on(tear, Duration::from_millis(100) + rng.millis(900));
        let ended = running.kill();
        assert!(
            ended.errors.is_empty(),
            "run {run}: the child failed to write: {:?}",
            ended.errors
        );
        tears.count(ended.torn_role);
        retried += ended.retried;
        collected += ended.collected;
        keys = keys + ended.keys;
        lazy.cut_power();
        let checked = subject.check(&fixture, run, true, false);
        opens.push(checked.open);
        temporary += checked.temporary;
        unreferenced += checked.unreferenced;
    }
    let acknowledged = Acknowledged::read(&subject.acks).lines;
    println!(
        "power cuts: {runs} runs in {:.1} s, {}; \
         acknowledged writes held: {acknowledged}; \
         files the children's collection deleted: {collected}; key generations the \
         children's maintenance added: {}, retired: {}; writes made again after the \
         collection took their blob or a retirement their key: {retried}; collected after a \
         cut: {temporary} temporary files, {unreferenced} blobs no row named; store open \
         after a cut: {}",
        (monotonic() - started).as_secs_f64(),
        tears.summary(),
        keys.added,
        keys.retired,
        summary(&mut opens)
    );
    assert!(
        acknowledged > 0,
        "no write was acknowledged: the cuts tested nothing"
    );
    tears.check();
    assert!(
        keys.has_both(),
        "the children's maintenance added {} and retired {} key generations: no rotation \
         was cut through",
        keys.added,
        keys.retired
    );
    drop(lazy);
}
