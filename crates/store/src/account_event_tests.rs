//! The channel that wakes the sessions of an account: whatever the order of
//! commits, closings and subscriptions, each subscriber is told of what came
//! after it, of nothing else, and holds nothing open.

use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tabellarius_types::actor::Origin;
use tabellarius_types::id::{AccountId, AllocatedId};

use crate::account_tests::{Fixture, actor};
use crate::mail_model_tests::{Generator, SEED_VARIABLE, SeedReport, seed};
use crate::mail_test_support::{AT, Site, account, database, named, run};
use crate::test_families::create_test_account;
use crate::{
    ACCOUNT_IDLE_CLOSE, AccountSubscription, Batch, DatabaseName, KeyringFamily, MailboxFamily,
    MailboxOp, StoreError,
};

const CASES: u64 = 4;
const STEPS: u64 = 200;
/// Only a failure lasts as long.
const PATIENCE: Duration = Duration::from_secs(60);

fn other() -> AccountId {
    AccountId::from_allocated(account().allocated().saturating_add(1))
}

/// Whether `subscription` was told of a commit, which this forgets.
async fn is_told(subscription: &mut AccountSubscription) -> bool {
    let mut changed = pin!(subscription.changed());
    poll_fn(|context| match changed.as_mut().poll(context) {
        Poll::Ready(told) => {
            told.expect("the store is open");
            Poll::Ready(true)
        }
        Poll::Pending => Poll::Ready(false),
    })
    .await
}

/// Lets the account be idle for as long as it takes, and closes it.
async fn close_idle(site: &Site) {
    site.store().wait_released(account());
    site.clock.elapse(ACCOUNT_IDLE_CLOSE);
    let report = site.store().close_idle_accounts().await.expect("closed");
    assert!(report.failed.is_empty(), "{report:?}");
    let open = site.store().open_accounts().expect("an open store");
    assert!(!open.contains(&account()), "a subscriber keeps it open");
}

async fn run_case(label: &str, generator: &mut Generator) {
    let site = Site::open(label).await;
    let store = site.store();
    create_test_account(store, other()).await.expect("created");
    // Each with whether there is something it was not told yet.
    let mut subscribers: Vec<(AccountSubscription, bool)> = Vec::new();
    for step in 0..STEPS {
        match generator.below(12) {
            0..=3 => {
                let op = MailboxOp::create_mailbox(named(&format!("box-{step}")));
                site.act(AT, op).await.expect("committed");
                for (_, is_owed) in &mut subscribers {
                    *is_owed = true;
                }
            }
            // One that commits nothing tells nothing.
            4 => {
                let op = MailboxOp::create_mailbox(named("Inbox"));
                site.act(AT, op).await.expect_err("it exists");
            }
            5 => {
                let mut batch = Batch::new(actor(), Origin::System, AT);
                batch.push::<MailboxFamily>(MailboxOp::create_role_mailboxes(1));
                let committed = store.submit(DatabaseName::Account(other()), batch).await;
                committed.expect("committed");
            }
            6 | 7 => close_idle(&site).await,
            8 | 9 => {
                let subscription = store.subscribe(account()).expect("an open store");
                subscribers.push((subscription, false));
            }
            _ if subscribers.is_empty() => {}
            10 => {
                let picked = generator.below(subscribers.len() as u64) as usize;
                drop(subscribers.swap_remove(picked));
            }
            // Some are slow: they are told later, and once.
            _ => {
                let picked = generator.below(subscribers.len() as u64) as usize;
                let (subscription, is_owed) = &mut subscribers[picked];
                let owed = std::mem::take(is_owed);
                assert_eq!(is_told(subscription).await, owed, "step {step}");
            }
        }
        let expected: &[AccountId] = if subscribers.is_empty() {
            &[]
        } else {
            &[account()]
        };
        let events = &store.state().expect("an open store").events;
        assert_eq!(events.accounts(), expected, "step {step}");
    }
    for (mut subscription, is_owed) in subscribers {
        assert_eq!(is_told(&mut subscription).await, is_owed);
        assert!(!is_told(&mut subscription).await);
    }
}

#[test]
fn a_subscriber_is_told_of_the_last_commit_whatever_came_between() {
    let seed = seed();
    println!("{SEED_VARIABLE}={seed}");
    let _report = SeedReport(seed);
    run(async {
        for case in 0..CASES {
            let mut generator = Generator(seed.wrapping_add(case));
            run_case(&format!("events-{case}"), &mut generator).await;
        }
    });
}

/// Every session subscribes, reads, and waits, while commits, closings and
/// other sessions go on: one that missed the last commit would wait for ever.
#[test]
fn sessions_all_read_the_last_commit_while_the_account_closes_and_opens() {
    const COMMITS: i64 = 150;
    const SESSIONS: usize = 6;
    // The writer tells them from the threads of the pool.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let site = Arc::new(Site::open("events-raced").await);
        let mut sessions = tokio::task::JoinSet::new();
        for session in 0..SESSIONS {
            let site = Arc::clone(&site);
            sessions.spawn(async move {
                let mut reads = 0usize;
                let mut subscription = site.store().subscribe(account()).expect("open");
                loop {
                    let count = site.store().read(database(), |connection| {
                        let sql = "SELECT count(*) FROM mailboxes WHERE name LIKE 'raced%'";
                        connection.query_row(sql, [], |row| row.get::<_, i64>(0))
                    });
                    if count.await.expect("read") == COMMITS {
                        return;
                    }
                    // Some leave and come back, so the channel goes and comes.
                    reads += 1;
                    if reads.is_multiple_of(session + 2) {
                        drop(subscription);
                        subscription = site.store().subscribe(account()).expect("open");
                        continue;
                    }
                    subscription.changed().await.expect("the store is open");
                }
            });
        }
        for number in 0..COMMITS {
            let op = MailboxOp::create_mailbox(named(&format!("raced-{number}")));
            site.act(AT, op).await.expect("committed");
            // Sometimes the sessions come to a rest, and the account closes.
            let mut is_open = number % 10 == 0;
            while is_open {
                site.clock.elapse(ACCOUNT_IDLE_CLOSE);
                let report = site.store().close_idle_accounts().await.expect("closed");
                is_open = !report.closed.contains(&account());
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        let all_read = async {
            while let Some(session) = sessions.join_next().await {
                session.expect("it read them all");
            }
        };
        tokio::time::timeout(PATIENCE, all_read)
            .await
            .expect("a session missed the last commit");
        let events = &site.store().state().expect("open").events;
        assert_eq!(events.accounts(), []);
    });
}

/// A session the server forgot must not keep the data directory locked.
#[test]
fn a_subscription_that_is_kept_does_not_hold_the_store() {
    let fixture = Fixture::new("events-close");
    let store = fixture.open();
    let mut subscription = store.subscribe(account()).expect("open");
    // It returns once the lock of the directory is released.
    fixture.close(store);
    let told = fixture.runtime.block_on(subscription.changed());
    assert!(matches!(told, Err(StoreError::Closed)), "{told:?}");
    let store = fixture.open();
    drop(subscription);
    fixture.close(store);
}

#[test]
fn a_commit_of_the_server_tells_no_account() {
    run(async {
        let site = Site::open("events-global").await;
        let mut subscription = site.store().subscribe(account()).expect("open");
        let keys = site.store().new_account_keys(other()).expect("keys");
        let mut batch = Batch::new(actor(), Origin::System, AT);
        batch.push::<KeyringFamily>(keys);
        let committed = site.store().submit(DatabaseName::Global, batch).await;
        committed.expect("committed");
        assert!(!is_told(&mut subscription).await);
    });
}

#[test]
fn a_replay_tells_that_the_mail_is_there() {
    run(async {
        let recorded = Site::open("events-recorded").await;
        let log = recorded.store().recorded_oplog(database()).await;
        let site = Site::open_empty("events-replayed").await;
        let mut subscription = site.store().subscribe(account()).expect("open");
        let replayed = site.store().replay(database(), log.expect("read"));
        replayed.await.expect("replayed");
        assert!(is_told(&mut subscription).await);
    });
}
