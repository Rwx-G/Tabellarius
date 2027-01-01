//! What the limits of a Sending identity let through, now and after a restart.

use tabellarius_types::Clock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::SENDING_COUNTS_RETENTION;
use tabellarius_types::sending::SendingLimits;

use super::*;
use crate::sending_counts::latest;
use crate::{NoPlaces, Places, SendingCounts, SendingPeriod};

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn identity(number: u64) -> SendingIdentityId {
    SendingIdentityId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

fn limits(per_minute: u32, per_hour: u32, per_day: u32) -> SendingLimits {
    SendingLimits {
        per_minute,
        per_hour,
        per_day,
        ..SendingLimits::default()
    }
}

const fn length(period: SendingPeriod) -> Duration {
    match period {
        SendingPeriod::Minute => MINUTE,
        SendingPeriod::Hour => HOUR,
        SendingPeriod::Day => DAY,
    }
}

async fn load(store: &Store, clock: &Arc<ManualClock>) -> SendingCounts {
    let counts = SendingCounts::load(store, clock.clone()).await;
    counts.expect("read")
}

/// A server that stopped in good order and started again.
async fn restarted(site: &Site, store: Store, clock: &Arc<ManualClock>) -> (Store, SendingCounts) {
    store.close().await.expect("closed");
    let store = site.open_at(clock.clone()).await;
    let counts = load(&store, clock).await;
    (store, counts)
}

async fn rows(store: &Store) -> Vec<(i64, i64, i64)> {
    let listed = store.read(QUEUE, |connection| {
        connection
            .prepare("SELECT identity, minute, recipients FROM sending_counts ORDER BY 1, 2")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect()
    });
    listed.await.expect("read")
}

/// A splitmix64 generator: the test needs reproducible draws, not
/// unpredictable ones.
struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % bound
    }
}

/// The model is the list of what was taken, and when.
#[tokio::test]
async fn no_period_has_more_than_its_limit_and_a_place_comes_back_a_slice_late_at_most() {
    let site = Site::new("counts-model");
    let store = site.open().await;
    // Each has its turn to be the one that is reached.
    for (number, limits) in [
        limits(7, 1000, 9000),
        limits(20, 60, 9000),
        limits(50, 90, 140),
    ]
    .iter()
    .enumerate()
    {
        let clock = Arc::new(ManualClock::new(AT));
        let counts = load(&store, &clock).await;
        let shop = identity(1);
        let mut draws = Draws(number as u64);
        let mut taken: Vec<(Duration, u32, Places)> = Vec::new();
        let mut reached = [0; SendingPeriod::ALL.len()];
        for _ in 0..20_000 {
            let pause = [SECOND / 3, 4 * SECOND, MINUTE, 20 * MINUTE][draws.below(4) as usize];
            clock.elapse(pause * draws.below(3) as u32);
            let now = clock.monotonic();
            if draws.below(8) == 0 && !taken.is_empty() {
                let (_, _, places) = taken.swap_remove(draws.below(taken.len() as u64) as usize);
                counts.give_back(places);
            }
            let recipients = 1 + draws.below(6) as u32;
            let within = |time: Duration| -> u32 {
                let recent = taken.iter().filter(|(at, ..)| now - *at < time);
                recent.map(|(_, recipients, _)| recipients).sum()
            };
            let looked = counts.look(shop, limits, recipients);
            match counts.take(shop, limits, recipients) {
                Ok(places) => {
                    assert_eq!(looked, Ok(()));
                    for period in SendingPeriod::ALL {
                        let all = within(length(period)) + recipients;
                        assert!(all <= period.limit(limits), "{period:?}: {all}");
                    }
                    taken.push((now, recipients, places));
                }
                Err(refused) => {
                    assert_eq!(looked, Err(refused));
                    let NoPlaces::Now(period) = refused else {
                        panic!("{refused}");
                    };
                    let all = within(length(period) + latest(period)) + recipients;
                    assert!(all > period.limit(limits), "{period:?}: {all}");
                    reached[SendingPeriod::ALL
                        .iter()
                        .position(|each| *each == period)
                        .expect("one of them")] += 1;
                }
            }
        }
        assert!(reached[number] > 100, "never reached: {reached:?}");
    }
}

#[tokio::test]
async fn a_message_gets_places_for_all_its_recipients_or_none_and_is_told_which_limit() {
    let site = Site::new("counts-told");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(clock.clone()).await;
    let counts = load(&store, &clock).await;
    let (shop, other) = (identity(1), identity(2));
    let limits = limits(10, 12, 13);
    let ever = |period| Err(NoPlaces::Ever(period));
    for (recipients, expected) in [
        (11, ever(SendingPeriod::Minute)),
        (13, ever(SendingPeriod::Hour)),
        (14, ever(SendingPeriod::Day)),
        (10, Ok(())),
    ] {
        assert_eq!(counts.look(shop, &limits, recipients), expected);
    }
    let first = counts.take(shop, &limits, 8).expect("room for them");
    let now = |period| NoPlaces::Now(period);
    assert_eq!(
        counts.take(shop, &limits, 3),
        Err(now(SendingPeriod::Minute))
    );
    counts.take(shop, &limits, 2).expect("nothing was taken");
    // Of two that are reached, the one that is over last.
    assert_eq!(counts.look(shop, &limits, 3), Err(now(SendingPeriod::Hour)));
    assert_eq!(counts.look(shop, &limits, 4), Err(now(SendingPeriod::Day)));
    counts.take(other, &limits, 10).expect("its own places");
    counts.give_back(first);
    counts.take(shop, &limits, 8).expect("given back");
    counts.look(shop, &limits, 1).expect_err("not twice");
    // Given back when nothing counts it any more, it frees no other place.
    let late = counts.take(other, &limits, 1).expect_err("reached");
    assert_eq!(late.period(), SendingPeriod::Minute);
}

#[tokio::test]
async fn places_given_back_late_are_those_of_their_time() {
    let site = Site::new("counts-late");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(clock.clone()).await;
    let counts = load(&store, &clock).await;
    let limits = limits(5, 10, 10);
    let first = counts.take(identity(1), &limits, 5).expect("free");
    clock.elapse(2 * MINUTE);
    counts
        .take(identity(1), &limits, 5)
        .expect("another minute");
    counts.give_back(first);
    assert_eq!(
        counts.look(identity(1), &limits, 1),
        Err(NoPlaces::Now(SendingPeriod::Minute))
    );
    clock.elapse(2 * MINUTE);
    counts
        .take(identity(1), &limits, 5)
        .expect("the hour has 5");
    counts
        .look(identity(1), &limits, 1)
        .expect_err("and no more");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_many_at_the_same_moment_as_many_are_let_through_as_there_are_places() {
    let site = Site::new("counts-together");
    let store = site.open().await;
    let counts = Arc::new(load(&store, &Arc::new(ManualClock::new(AT))).await);
    let mut takers = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let counts = Arc::clone(&counts);
        takers.spawn(async move { counts.take(identity(1), &limits(21, 100, 100), 2).is_ok() });
    }
    let let_through = takers.join_all().await.into_iter().filter(|taken| *taken);
    assert_eq!(let_through.count(), 10);
}

#[tokio::test]
async fn what_is_kept_counts_after_a_restart_until_its_time_is_over() {
    let site = Site::new("counts-restart");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(clock.clone()).await;
    let counts = load(&store, &clock).await;
    let limits = limits(10, 20, 30);
    for recipients in [4, 6] {
        let places = counts.take(identity(1), &limits, recipients);
        let kept = counts.keep(&store, places.expect("free")).await;
        kept.expect("journaled");
    }
    let minute = AT / 60_000;
    let (store, counts) = restarted(&site, store, &clock).await;
    assert_eq!(rows(&store).await, [(1, minute, 10)]);
    let reached = |period| Err(NoPlaces::Now(period));
    let look = |counts: &SendingCounts, recipients| counts.look(identity(1), &limits, recipients);
    assert_eq!(look(&counts, 1), reached(SendingPeriod::Minute));
    counts.look(identity(2), &limits, 1).expect("another one");

    // Later in the day, each of the longer ones counts it still.
    for (elapsed, recipients, expected) in [
        (HOUR - MINUTE, 11, SendingPeriod::Hour),
        (22 * HOUR, 21, SendingPeriod::Day),
    ] {
        clock.elapse(elapsed);
        let wide = SendingLimits {
            per_minute: 100,
            ..limits
        };
        let (_, counts) = (&store, load(&store, &clock).await);
        let wide = match expected {
            SendingPeriod::Day => SendingLimits {
                per_hour: 100,
                ..wide
            },
            _ => wide,
        };
        assert_eq!(
            counts.look(identity(1), &wide, recipients),
            reached(expected)
        );
        counts
            .look(identity(1), &wide, recipients - 1)
            .expect("as many as are left");
    }
    clock.elapse(3 * HOUR);
    let counts = load(&store, &clock).await;
    look(&counts, 10).expect("the day is over");
}

/// Set back by a year, the clock would have the counts stay for that year, or
/// forgotten: neither.
#[tokio::test]
async fn a_count_from_the_future_is_of_now_and_is_over_a_day_later() {
    let site = Site::new("counts-future");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(clock.clone()).await;
    let counts = load(&store, &clock).await;
    let limits = limits(10, 20, 30);
    let take = counts.take(identity(1), &limits, 7).expect("free");
    counts.keep(&store, take).await.expect("journaled");
    clock.advance(-60_000);
    let take = counts.take(identity(1), &limits, 3).expect("free");
    counts.keep(&store, take).await.expect("journaled");
    assert!(counts.look(identity(1), &limits, 1).is_err(), "set back");
    clock.advance(-365 * 24 * 60 * 60 * 1000);
    let minute = clock.now_unix_ms() / 60_000;
    let (store, counts) = restarted(&site, store, &clock).await;
    assert!(counts.look(identity(1), &limits, 1).is_err(), "restarted");
    let (store, _) = restarted(&site, store, &clock).await;
    assert_eq!(rows(&store).await, [(1, minute, 10)], "one count, of now");
    clock.elapse(DAY + HOUR + MINUTE);
    let counts = load(&store, &clock).await;
    counts.look(identity(1), &limits, 10).expect("over");
}

#[tokio::test]
async fn what_counts_no_more_is_pruned() {
    let site = Site::new("counts-prune");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(clock.clone()).await;
    let counts = load(&store, &clock).await;
    let limits = limits(10, 20, 30);
    let keep = async |number| {
        let places = counts.take(identity(number), &limits, 1).expect("free");
        counts.keep(&store, places).await.expect("journaled");
        clock.elapse(SECOND);
        store.commit_due_journals().await.expect("committed");
    };
    keep(1).await;
    clock.elapse(SENDING_COUNTS_RETENTION - MINUTE);
    keep(2).await;
    let prune = async || {
        store.maintain(&NoAlerts).await.expect("open");
        counts.prune(&store).await.expect("pruned");
        clock.elapse(SECOND);
        store.commit_due_journals().await.expect("committed");
        let rows = rows(&store).await;
        rows.iter().map(|row| row.0).collect::<Vec<_>>()
    };
    assert_eq!(prune().await, [1, 2]);
    clock.elapse(2 * MINUTE);
    assert_eq!(prune().await, [2]);
    clock.elapse(SENDING_COUNTS_RETENTION);
    assert!(prune().await.is_empty());
    // A clock that jumps ahead is not believed at once.
    keep(3).await;
    let ahead = i64::try_from((2 * SENDING_COUNTS_RETENTION).as_millis()).expect("days");
    clock.set(clock.now_unix_ms() + ahead);
    assert_eq!(prune().await, [3]);
}

/// Nobody else writes to the journal, and no maintenance runs.
#[tokio::test]
async fn a_count_is_on_disk_soon_after_it_is_kept() {
    let site = Site::new("counts-soon");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<QueueFamily>()
        .build()
        .expect("registry");
    let clock = Arc::new(tabellarius_types::SystemClock);
    let store = Store::open(
        site.0.join("data"),
        test_master_keys(&site.0.join("credentials")).expect("KEK"),
        Arc::new(registry),
        clock.clone(),
    );
    let store = store.await.expect("opened");
    let counts = SendingCounts::load(&store, clock).await.expect("read");
    let written = async {
        for recipients in 1..=2 {
            let places = counts.take(identity(1), &SendingLimits::default(), 1);
            let kept = counts.keep(&store, places.expect("free")).await;
            kept.expect("journaled");
            let sum = async || rows(&store).await.iter().map(|row| row.2).sum::<i64>();
            while sum().await < recipients {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    tokio::select! {
        () = counts.run(&store) => panic!("the store is open"),
        written = tokio::time::timeout(Duration::from_secs(60), written) => {
            written.expect("committed without a further write");
        }
    }
}
