//! A power cut in the middle of any write that makes a store, the database of an
//! account or the sample of Shadow mode: the next start opens what is there.

#![forbid(unsafe_code)]

mod common;

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tabellarius_crypto::MasterKeys;
use tabellarius_store::test_families::{ZETA_SAMPLES, Zeta, create_test_account};
use tabellarius_store::{DatabaseName, IntentRegistry, KeyringFamily, Registry, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_vfs::FileRole;
use tabellarius_vfs::faults::tear_write;

/// `<nth> <kept> <role>` for the child: its `nth` write to a file of the role keeps no
/// more than that, and is its last act.
const TEAR: &str = "TABELLARIUS_TORN_BEGINNING";
/// What the child exits with once its write is torn.
const TORN: i32 = 43;
/// The children that run at the same time: each waits for the disk most of its time.
const AT_ONCE: usize = 8;

fn account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN)
}

async fn open(data: PathBuf, keys: Arc<MasterKeys>) -> Result<Store, StoreError> {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<Zeta>();
    let registry = Arc::new(registry.build().expect("the owners register"));
    let intents = Arc::new(IntentRegistry::builder().build().expect("none"));
    Store::open_with_intents(data, keys, registry, intents, common::clock()).await
}

/// Makes what is not there yet, and keeps a row in the sample.
async fn begin(store: &Store) -> Result<(), StoreError> {
    let name = DatabaseName::Account(account());
    match store.read(name, |_| Ok(())).await {
        Err(StoreError::UnknownAccount { .. }) => create_test_account(store, account()).await?,
        read => read?,
    }
    let actor = Actor::new(Principal::System);
    store.begin_shadow(actor, Origin::System, 1).await?;
    let row = format!("INSERT INTO {ZETA_SAMPLES} (blob) VALUES ('kept')");
    let write = store.write_shadow::<Zeta, _>(move |tx| Ok(tx.execute(&row, [])?));
    write.await?;
    Ok(())
}

#[test]
fn child_process() {
    let Ok(tear) = std::env::var(TEAR) else {
        return;
    };
    let numbers: Vec<u64> = tear
        .split(' ')
        .map(|it| it.parse().expect("a number"))
        .collect();
    let role = [FileRole::Database, FileRole::Wal][usize::try_from(numbers[2]).expect("a role")];
    let nth = NonZeroU64::new(numbers[0]).expect("counted from one");
    tear_write(nth, numbers[1], role, |_| std::process::exit(TORN));
    let (data, keys) = common::child_setup();
    common::runtime().block_on(async {
        let store = open(data, keys).await.expect("opened");
        begin(&store).await.expect("made");
        store.close().await.expect("closed");
    });
}

/// Tears the `nth` write to a file of the role `code`, then opens the store and has it
/// go on. `None` when it has fewer writes.
fn tear(code: usize, kept: u64, nth: u64) -> Option<Result<(), StoreError>> {
    let fixture = common::Fixture::new(&format!("torn-{code}-{kept}-{nth}"));
    let ended = fixture
        .child_command("child_process")
        .env(TEAR, format!("{nth} {kept} {code}"))
        .output()
        .expect("run");
    match ended.status.code() {
        Some(0) => return None,
        Some(TORN) => {}
        _ => panic!("write {nth}: {ended:?}"),
    }
    Some(fixture.runtime.block_on(async {
        let store = open(fixture.data(), fixture.keys(&[1])).await?;
        begin(&store).await?;
        store.close().await
    }))
}

#[test]
fn a_store_opens_whatever_write_of_its_beginning_was_torn() {
    // The first bytes of a page, half of it, and all but its last bytes.
    for (code, kept) in [(0, 15), (0, 2047), (0, 4090), (1, 2047)] {
        let next = AtomicU64::new(1);
        let torn = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..AT_ONCE {
                scope.spawn(|| {
                    loop {
                        let nth = next.fetch_add(1, Ordering::Relaxed);
                        let Some(opened) = tear(code, kept, nth) else {
                            break;
                        };
                        torn.fetch_add(1, Ordering::Relaxed);
                        assert!(
                            opened.is_ok(),
                            "write {nth} to a file of role {code}, {kept} bytes kept: {opened:?}"
                        );
                    }
                });
            }
        });
        // Four databases at the least: the two of a store, an account's and the sample.
        assert!(torn.into_inner() >= 4, "role {code}");
    }
}

/// Such a database has rows, and it is damage that took its pages.
#[test]
fn a_cut_database_that_has_a_wal_is_refused_and_left_as_it_is() {
    let fixture = common::Fixture::new("cut-with-a-wal");
    let keys = fixture.keys(&[1]);
    let store = fixture.runtime.block_on(open(fixture.data(), keys.clone()));
    fixture.close(store.expect("opened"));
    let path = fixture.path("queue.db");
    let page = std::fs::read(&path).expect("the database");
    std::fs::write(&path, &page[..100]).expect("cut");
    std::fs::write(fixture.path("queue.db-wal"), b"frames").expect("a WAL");
    let opened = fixture.runtime.block_on(open(fixture.data(), keys));
    assert!(matches!(opened, Err(StoreError::Vfs { .. })));
    assert_eq!(std::fs::read(&path).expect("the database"), page[..100]);
}
