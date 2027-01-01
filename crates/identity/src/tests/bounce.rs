//! The keys of the bounce tokens over a real store: what each signs, for how
//! long it is taken, and what it holds back.

use std::num::NonZeroU64;

use tabellarius_crypto::KeyGeneration;
use tabellarius_types::Clock as _;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::id::{AllocatedId, DeliveryId};
use tabellarius_types::limits::{
    BOUNCE_KEY_TAKEN_AFTER, BOUNCE_KEYS_MAX, WALL_CLOCK_RECORD_INTERVAL,
};

use super::*;
use crate::{BounceKeyRefusal, BounceKeys, BounceTokenCheck};

/// Has `global.db` take no key, as on a full disk.
const FULL: &str = "CREATE TRIGGER full BEFORE INSERT ON bounce_keys
                    BEGIN SELECT RAISE(ABORT, 'no room'); END";
const NOT_FULL: &str = "DROP TRIGGER full";
const TAKEN_AFTER_MS: i64 = BOUNCE_KEY_TAKEN_AFTER.as_millis() as i64;
/// The store records a time that is later than the last one by more than its
/// interval.
const NEXT_RECORD_MS: i64 = WALL_CLOCK_RECORD_INTERVAL.as_millis() as i64 + 1;

fn delivery(number: u64) -> DeliveryId {
    DeliveryId::from_allocated(NonZeroU64::new(number).expect("not 0"))
}

async fn keys_of(store: &Store) -> BounceKeys {
    BounceKeys::load(store, AT).await.expect("loaded")
}

fn versions(keys: &BounceKeys) -> Vec<u16> {
    keys.shown().iter().map(|key| key.version).collect()
}

#[track_caller]
fn token(keys: &BounceKeys, store: &Store, number: u64) -> BounceToken {
    let token = keys.token(store, delivery(number));
    token.expect("the store is open").expect("a key signs")
}

#[track_caller]
fn check(keys: &BounceKeys, store: &Store, token: &BounceToken, at: i64) -> BounceTokenCheck {
    keys.check(store, token, at).expect("the store is open")
}

impl Site {
    /// Lets time pass until `at`, which `store` records.
    async fn passes_to(&self, store: &Store, at: i64) {
        let passed = u64::try_from(at - self.1.now_unix_ms()).expect("later");
        self.1.elapse(Duration::from_millis(passed));
        store.maintain(&NoAlerts).await.expect("open");
    }
}

/// `token` with its MAC and the version `version`.
fn with_version(token: &BounceToken, version: u16) -> BounceToken {
    let mut mac = [0; BounceToken::MAC_BYTES];
    let delivery = token.verified(|_, its| {
        mac = *its;
        true
    });
    BounceToken::signed(version, delivery.expect("taken as right"), |_| mac)
}

#[tokio::test]
async fn a_start_makes_the_first_key_and_the_next_one_finds_it() {
    let site = Site::new("bounce-start");
    let server = site.first_start().await;
    let store = &server.store;
    let keys = keys_of(store).await;
    assert_eq!(versions(&keys), [1]);
    let ours = token(&keys, store, 7);
    assert_eq!(
        check(&keys, store, &ours, AT),
        BounceTokenCheck::Of(delivery(7))
    );

    let [mac] = [token(&keys, store, 8)].map(|other| {
        let mut mac = [0; BounceToken::MAC_BYTES];
        other.verified(|_, its| {
            mac = *its;
            true
        });
        mac
    });
    let another = BounceToken::signed(1, delivery(7), |_| mac);
    assert_eq!(check(&keys, store, &another, AT), BounceTokenCheck::Forged);
    for version in [0, 2, u16::MAX] {
        let unknown = with_version(&ours, version);
        assert_eq!(
            check(&keys, store, &unknown, AT),
            BounceTokenCheck::NoSuchKey
        );
    }
    let before = keys.shown();
    server.stop().await;

    let server = site.start().await;
    let keys = keys_of(&server.store).await;
    assert_eq!(keys.shown(), before);
    assert_eq!(
        check(&keys, &server.store, &ours, AT),
        BounceTokenCheck::Of(delivery(7))
    );
    server.stop().await;
}

#[tokio::test]
async fn a_key_that_was_replaced_is_taken_for_its_time_and_its_version_never_comes_back() {
    let site = Site::new("bounce-window");
    let server = site.first_start().await;
    let store = &server.store;
    let keys = keys_of(store).await;
    let old = token(&keys, store, 1);
    let rotated_at = AT + 1_000;
    let made = keys.rotate(store, peer(), rotated_at).await;
    assert_eq!(made.expect("made").version, 2);
    let new = token(&keys, store, 1);
    assert_eq!(new.key_version(), 2);
    assert_eq!(
        check(&keys, store, &with_version(&old, 2), rotated_at),
        BounceTokenCheck::Forged
    );

    let last = rotated_at + TAKEN_AFTER_MS;
    let of = BounceTokenCheck::Of(delivery(1));
    for keys in [&keys, &keys_of(store).await] {
        for (at, expected) in [(last, of), (last + 1, BounceTokenCheck::NoSuchKey)] {
            assert_eq!(check(keys, store, &old, at), expected);
            assert_eq!(check(keys, store, &new, at), of);
        }
    }
    site.passes_to(store, last).await;
    keys.keep(store, last).await.expect("kept");
    assert_eq!(server.count("bounce_keys").await, 2);
    let over = last + NEXT_RECORD_MS;
    site.passes_to(store, over).await;
    keys.keep(store, over).await.expect("kept");
    assert_eq!(server.count("bounce_keys").await, 1);
    assert_eq!(versions(&keys), [2]);
    keys.rotate(store, peer(), over).await.expect("made");
    assert_eq!(versions(&keys), [2, 3]);
    assert_eq!(
        server
            .count("audit_entries WHERE action = 'bounce_key.rotate'")
            .await,
        2
    );
    server.stop().await;
}

/// No entry of the audit log names a generation here, which would hold it back
/// for ever.
#[tokio::test]
async fn a_rotation_of_the_server_key_makes_another_key_and_the_old_generation_goes_in_time() {
    let site = Site::new("bounce-dek");
    let store = site.open().await;
    let keys = keys_of(&store).await;
    let old = store.newest_server_dek_generation().expect("one");
    keys.keep(&store, AT).await.expect("nothing to do");
    assert_eq!(versions(&keys), [1]);
    let sent = token(&keys, &store, 1);

    store.rotate_server_dek().await.expect("rotated");
    assert_eq!(
        check(&keys, &store, &token(&keys, &store, 1), AT),
        BounceTokenCheck::Of(delivery(1)),
        "the older key signs until another is made"
    );
    keys.keep(&store, AT).await.expect("another is made");
    let generations: Vec<KeyGeneration> =
        keys.shown().iter().map(|key| key.key_generation).collect();
    let newest = store.newest_server_dek_generation().expect("one");
    assert_eq!(generations, [old, newest]);
    keys.keep(&store, AT).await.expect("nothing to do");
    assert_eq!(versions(&keys), [1, 2]);

    let last = AT + TAKEN_AFTER_MS;
    site.passes_to(&store, last).await;
    keys.keep(&store, last).await.expect("nothing to do");
    assert_eq!(
        check(&keys, &store, &sent, last),
        BounceTokenCheck::Of(delivery(1))
    );
    let held_back = store.retire_server_dek(old).await.expect_err("named");
    assert!(
        matches!(
            held_back,
            StoreError::ServerDekNamed {
                table: "bounce_keys",
                rows: 1,
                ..
            }
        ),
        "{held_back:?}"
    );
    let over = last + NEXT_RECORD_MS;
    site.passes_to(&store, over).await;
    keys.keep(&store, over).await.expect("pruned");
    store
        .retire_server_dek(old)
        .await
        .expect("nothing names it");
    assert_eq!(
        check(&keys, &store, &sent, last + 1),
        BounceTokenCheck::NoSuchKey
    );
    drop(keys);
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");
}

#[tokio::test]
async fn so_many_keys_are_there_at_once_and_time_makes_room() {
    let site = Site::new("bounce-many");
    let server = site.first_start().await;
    let store = &server.store;
    let keys = keys_of(store).await;
    for _ in 1..BOUNCE_KEYS_MAX {
        keys.rotate(store, peer(), AT).await.expect("made");
    }
    let first_goes_at = AT + TAKEN_AFTER_MS;
    let refused = refusal(keys.rotate(store, peer(), AT + 1).await);
    let too_many = BounceKeyRefusal::TooMany {
        from_unix_ms: first_goes_at,
    };
    assert_eq!(refused, Refusal::BounceKey(too_many));
    assert_eq!(keys.shown().len(), BOUNCE_KEYS_MAX);
    site.passes_to(store, first_goes_at + 1).await;
    keys.keep(store, first_goes_at + 1).await.expect("pruned");
    assert_eq!(keys.shown().len(), 1);
    let made = keys.rotate(store, peer(), first_goes_at + 1).await;
    assert_eq!(
        usize::from(made.expect("made").version),
        BOUNCE_KEYS_MAX + 1
    );

    // A token has room for so many versions.
    let used_up = format!(
        "UPDATE sqlite_sequence SET seq = {} WHERE name = 'bounce_keys'",
        u16::MAX
    );
    store.tamper(GLOBAL, &used_up).await.expect("written");
    let refused = refusal(keys.rotate(store, peer(), first_goes_at + 2).await);
    assert_eq!(refused, Refusal::BounceKey(BounceKeyRefusal::NoneLeft));
    drop(keys);
    server.stop().await;
}

/// The commit fails at its last sync, so the next start may find it or not.
#[tokio::test]
async fn whatever_a_lost_confirmation_came_to_no_token_is_lost() {
    let site = Site::new("bounce-unknown");
    let server = site.first_start().await;
    let store = &server.store;
    let keys = keys_of(store).await;
    let failing = store.fail_wal_sync(GLOBAL, WalSync::File);
    failing.expect("open");
    let rotated = keys.rotate(store, peer(), AT).await;
    assert!(
        matches!(rotated, Err(ChangeError::Unknown(_))),
        "{rotated:?}"
    );
    let sent = token(&keys, store, 1);
    assert_eq!(sent.key_version(), 1);
    keys.finish().await;
    drop(keys);
    let Server { store, .. } = server;
    let store = Arc::into_inner(store).expect("the last holder");
    // Its writer stopped: it has nothing to close cleanly.
    let _ = store.close().await;

    let server = site.start().await;
    let keys = keys_of(&server.store).await;
    let found = check(&keys, &server.store, &sent, AT);
    assert_eq!(found, BounceTokenCheck::Of(delivery(1)));
    server.stop().await;
}

/// The clock alone is ahead: the time of the store follows it by no more than can
/// have passed.
#[tokio::test]
async fn a_clock_that_is_ahead_deletes_no_key_that_is_still_needed() {
    let site = Site::new("bounce-clock-ahead");
    let server = site.first_start().await;
    let store = &server.store;
    let keys = keys_of(store).await;
    let sent = token(&keys, store, 1);
    keys.rotate(store, peer(), AT).await.expect("made");
    let ahead = AT + TAKEN_AFTER_MS + 1;
    // No time is recorded yet, as before the first look of a new server.
    keys.keep(store, ahead).await.expect("kept");
    assert_eq!(versions(&keys), [1, 2]);
    store.maintain(&NoAlerts).await.expect("open");
    site.1.set(ahead);
    store.maintain(&NoAlerts).await.expect("open");
    keys.keep(store, ahead).await.expect("kept");
    assert_eq!(versions(&keys), [1, 2]);
    assert_eq!(server.count("bounce_keys").await, 2);

    // Nor does one that is behind, whatever the store recorded before.
    site.1.set(AT);
    site.passes_to(store, ahead).await;
    keys.keep(store, AT).await.expect("kept");
    assert_eq!(versions(&keys), [1, 2]);
    assert_eq!(
        check(&keys, store, &sent, AT),
        BounceTokenCheck::Of(delivery(1))
    );

    // A key made meanwhile has the date of the clock.
    store.rotate_server_dek().await.expect("rotated");
    keys.keep(store, ahead + 5).await.expect("another is made");
    let made = keys.shown().last().map(|key| key.created_at_unix_ms);
    assert_eq!(made, Some(ahead + 5));
    server.stop().await;
}

#[tokio::test]
async fn a_store_that_takes_no_first_key_lets_the_server_start_and_has_one_later() {
    for is_rotated in [false, true] {
        let site = Site::new("bounce-full");
        let server = site.first_start().await;
        let store = &server.store;
        store.tamper(GLOBAL, FULL).await.expect("written");
        let keys = keys_of(store).await;
        assert_eq!(keys.shown(), []);
        let none = keys.token(store, delivery(1)).expect("the store is open");
        assert_eq!(none, None);
        let sent = BounceToken::signed(1, delivery(1), |_| [0; BounceToken::MAC_BYTES]);
        assert_eq!(check(&keys, store, &sent, AT), BounceTokenCheck::NoSuchKey);
        keys.keep(store, AT).await.expect_err("no room");
        keys.rotate(store, peer(), AT).await.expect_err("no room");
        assert_eq!(keys.shown(), []);

        store.tamper(GLOBAL, NOT_FULL).await.expect("there is room");
        let expected: &[u16] = match is_rotated {
            false => {
                keys.keep(store, AT + 1).await.expect("made");
                &[1]
            }
            true => {
                keys.rotate(store, peer(), AT + 1).await.expect("made");
                &[1, 2]
            }
        };
        assert_eq!(versions(&keys), expected);
        let ours = token(&keys, store, 1);
        assert_eq!(
            check(&keys, store, &ours, AT),
            BounceTokenCheck::Of(delivery(1))
        );
        assert_eq!(keys_of(store).await.shown(), keys.shown());
        server.stop().await;
    }
}

/// As after a commit whose confirmation was lost.
#[tokio::test]
async fn a_first_key_that_is_there_after_all_signs_and_no_other_is_made() {
    let site = Site::new("bounce-there");
    let server = site.first_start().await;
    let store = &server.store;
    store.tamper(GLOBAL, FULL).await.expect("written");
    let keys = keys_of(store).await;
    store.tamper(GLOBAL, NOT_FULL).await.expect("there is room");
    let there = keys_of(store).await.shown();
    assert_eq!(keys.shown(), []);
    keys.keep(store, AT + 1).await.expect("found");
    assert_eq!(keys.shown(), there);
    assert_eq!(server.count("bounce_keys").await, 1);
    server.stop().await;
}
