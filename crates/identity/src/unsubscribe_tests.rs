//! The recipients of List mail and their unsubscribes over a real store: whom a
//! link is of and for how long, and what it puts on a Suppression list.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_store::{Batch, DatabaseName, Store, StoreError};
use tabellarius_types::Clock as _;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AllocatedId, SendingIdentityId, SendingRecipientId};
use tabellarius_types::limits::{
    SENDING_RECIPIENT_DATED_EVERY, SENDING_RECIPIENT_RETENTION, SENDING_RECIPIENTS_PER_PRUNE,
    UNSUBSCRIBE_KEY_SIGNS, UNSUBSCRIBE_KEY_TAKEN_AFTER, WALL_CLOCK_RECORD_INTERVAL,
};
use tabellarius_types::sending::SendingIdentityType;
use tabellarius_types::unsubscribe::{UnsubscribeToken, Unsubscriber};

use crate::suppression_tests::{QUEUE, RECIPIENT, at, delivery, key, refused, submit};
use crate::tests::{AT, POINT, Server, Site, held, new};
use crate::{
    IdentityOp, KnowRecipients, KnownRecipient, ListRecipients, NewIdentity, SuppressionCause,
    UnsubscribeKeys, Unsubscribed, known_recipient, prune_known_recipients, prune_suppressions,
};

const GLOBAL: DatabaseName = DatabaseName::Global;
const KEYS: &str = "unsubscribe_keys";
const RECIPIENTS: &str = "sending_recipients";
const DAY_MS: i64 = milliseconds(SENDING_RECIPIENT_DATED_EVERY);
/// The store records a time that is later than the last one by more than its
/// interval.
const NEXT_RECORD_MS: i64 = milliseconds(WALL_CLOCK_RECORD_INTERVAL) + 1;

fn recipient(number: u64) -> SendingRecipientId {
    SendingRecipientId::from_allocated(number.try_into().expect("not 0"))
}

fn of(number: u64) -> Unsubscriber {
    Unsubscriber {
        recipient: recipient(number),
        delivery: delivery(number + 100),
    }
}

async fn keys_of(store: &Store) -> UnsubscribeKeys {
    UnsubscribeKeys::load(store, AT).await.expect("loaded")
}

/// Who has the id `number` in the tests of the tokens alone.
fn holder(number: u64) -> KnownRecipient {
    let address = format!("user{number}@example.net");
    KnownRecipient {
        identity: crate::ops::id_of(7).expect("not 0"),
        address: key(&address),
        recipient: address,
    }
}

fn sign(keys: &UnsubscribeKeys, number: u64) -> Option<UnsubscribeToken> {
    keys.token(of(number), holder(number).holder())
}

#[track_caller]
fn token(keys: &UnsubscribeKeys, number: u64) -> UnsubscribeToken {
    sign(keys, number).expect("a key signs")
}

/// Whom `token` is of while the id in it is still of the one it was made for.
fn check(keys: &UnsubscribeKeys, token: &UnsubscribeToken) -> Option<Unsubscriber> {
    let number = token.recipient().allocated().get();
    keys.check(token, Some(holder(number).holder()))
}

/// Has the keys of `store` kept at `time`, which it records.
async fn keep_at(site: &Site, store: &Arc<Store>, keys: &UnsubscribeKeys, time: i64) {
    let passed = u64::try_from(time - site.1.now_unix_ms()).expect("later");
    site.1.elapse(Duration::from_millis(passed));
    store.maintain(&NoAlerts).await.expect("open");
    keys.keep(store, time).await.expect("kept");
}

impl Server {
    async fn list_identity(&self, name: &str) -> SendingIdentityId {
        let identity = NewIdentity {
            kind: SendingIdentityType::List,
            ..new(name)
        };
        self.create(identity).await.expect("created");
        self.get(name).expect("there").0
    }

    /// Notes `recipients` as a message of `identity` submitted at `time` does.
    async fn know(&self, identity: SendingIdentityId, time: i64, recipients: &[&str]) {
        let know = KnowRecipients::of(identity, time, recipients.iter().copied());
        let know = know.expect("there is one");
        submit(&self.store, IdentityOp::KnowRecipients(Box::new(know))).await;
    }

    async fn known(&self, number: u64) -> Option<KnownRecipient> {
        let known = known_recipient(&self.store, recipient(number)).await;
        known.expect("read")
    }

    /// Unsubscribes the recipient `number` at `time`.
    async fn unsubscribe(&self, number: u64, time: i64) -> Unsubscribed {
        let known = self.known(number).await.expect("known");
        let (identities, store) = (&self.identities, &self.store);
        let asked = identities.unsubscribe(store, known, delivery(number + 100), time, |_| ());
        asked.await.expect("written")
    }

    /// When each recipient was last written to, by id.
    async fn dates(&self) -> Vec<(i64, i64)> {
        let sql = "SELECT id, submitted_at FROM sending_recipients ORDER BY id";
        let read = self.store.read(QUEUE, move |connection| {
            let mut select = connection.prepare(sql)?;
            let rows = select.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        });
        read.await.expect("read")
    }
}

#[tokio::test]
async fn a_link_is_of_whom_it_was_made_for_and_no_bit_of_it_can_change() {
    let site = Site::new("unsubscribe-token");
    let server = site.first_start().await;
    let keys = keys_of(&server.store).await;
    let ours = token(&keys, 1);
    assert_eq!(check(&keys, &ours), Some(of(1)));

    let text = ours.to_string();
    let alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    let mut read = 0;
    for (at, was) in text.char_indices() {
        let value = alphabet.find(was).expect("of the alphabet");
        for bit in 0..5 {
            let other = alphabet.as_bytes()[value ^ (1 << bit)];
            let mut altered = text.clone().into_bytes();
            altered[at] = other;
            let altered = String::from_utf8(altered).expect("text");
            if let Some(altered) = UnsubscribeToken::read(&altered) {
                read += 1;
                assert_eq!(check(&keys, &altered), None, "{altered} at {at}");
            }
        }
    }
    assert!(
        read > 200,
        "{read}: the others have no structure of a token"
    );
    server.stop().await;

    let server = site.start().await;
    let keys = keys_of(&server.store).await;
    assert_eq!(check(&keys, &ours), Some(of(1)), "after a restart");
    assert_eq!(server.count(KEYS).await, 1);
    server.stop().await;

    // The key of another server.
    let other = Site::new("unsubscribe-other");
    let server = other.first_start().await;
    assert_eq!(check(&keys_of(&server.store).await, &ours), None);
    server.stop().await;
}

/// A database that is put back gives the id to somebody else.
#[tokio::test]
async fn a_link_is_of_nobody_once_another_recipient_has_its_id() {
    let site = Site::new("unsubscribe-holder");
    let server = site.first_start().await;
    let keys = keys_of(&server.store).await;
    let ours = token(&keys, 1);
    let same = holder(1);
    assert_eq!(keys.check(&ours, Some(same.holder())), Some(of(1)));
    let other_address = KnownRecipient {
        address: key("user2@example.net"),
        ..same.clone()
    };
    let other_identity = KnownRecipient {
        identity: crate::ops::id_of(8).expect("not 0"),
        ..same
    };
    for other in [other_address, other_identity] {
        assert_eq!(keys.check(&ours, Some(other.holder())), None, "{other:?}");
    }
    assert_eq!(keys.check(&ours, None), None);
    server.stop().await;
}

#[tokio::test]
async fn a_key_signs_for_its_time_and_its_links_work_for_theirs_after() {
    let site = Site::new("unsubscribe-window");
    let server = site.first_start().await;
    let store = &server.store;
    let keys = keys_of(store).await;
    let first = token(&keys, 1);
    let next_at = AT + milliseconds(UNSUBSCRIBE_KEY_SIGNS);
    keep_at(&site, store, &keys, next_at - 1).await;
    let last_of_the_first = token(&keys, 2);
    assert_eq!(last_of_the_first.key_version(), 1);

    let next_at = next_at + NEXT_RECORD_MS;
    keep_at(&site, store, &keys, next_at).await;
    let second = token(&keys, 1);
    assert_eq!(second.key_version(), 2);

    // For as long as the recipient of its last link is known.
    let over = next_at + milliseconds(UNSUBSCRIBE_KEY_TAKEN_AFTER);
    // The one that signed meanwhile had its time, too.
    keep_at(&site, store, &keys, over).await;
    for keys in [&keys, &keys_of(store).await] {
        assert_eq!(check(keys, &first), Some(of(1)));
        assert_eq!(check(keys, &last_of_the_first), Some(of(2)));
    }
    keep_at(&site, store, &keys, over + NEXT_RECORD_MS).await;
    for keys in [&keys, &keys_of(store).await] {
        assert_eq!(check(keys, &first), None);
        assert!(!keys.has_key_of(&first));
        assert_eq!(check(keys, &second), Some(of(1)));
        assert_eq!(token(keys, 1).key_version(), 3);
    }
    assert_eq!(server.count(KEYS).await, 2);
    server.stop().await;
}

/// A key derived from the server DEK would keep the older one for half a year.
#[tokio::test]
async fn a_rotation_of_the_server_key_changes_no_link_and_lets_the_older_one_retire() {
    let site = Site::new("unsubscribe-dek");
    let store = site.open().await;
    let keys = keys_of(&store).await;
    let sent = token(&keys, 1);
    let old = store.newest_server_dek_generation().expect("one");
    store.rotate_server_dek().await.expect("rotated");
    keys.keep(&store, AT).await.expect("sealed again");
    store
        .retire_server_dek(old)
        .await
        .expect("nothing names it");
    assert_eq!(token(&keys, 1), sent);
    assert_eq!(check(&keys_of(&store).await, &sent), Some(of(1)));
    let store = Arc::into_inner(store).expect("no other holds it");
    store.close().await.expect("closed");
}

#[tokio::test]
async fn a_server_that_cannot_keep_a_key_starts_and_has_one_once_it_can() {
    let site = Site::new("unsubscribe-full");
    let server = site.first_start().await;
    let store = &server.store;
    let full = "CREATE TRIGGER full BEFORE INSERT ON unsubscribe_keys
                BEGIN SELECT RAISE(ABORT, 'no room'); END";
    store.tamper(GLOBAL, full).await.expect("written");
    let keys = keys_of(store).await;
    assert_eq!(sign(&keys, 1), None);
    keys.keep(store, AT).await.expect_err("no room still");
    store
        .tamper(GLOBAL, "DROP TRIGGER full")
        .await
        .expect("written");
    keys.keep(store, AT).await.expect("made");
    let sent = token(&keys, 1);
    assert_eq!(check(&keys, &sent), Some(of(1)));

    // One that does not open is replaced, and nothing is taken for its links.
    let damaged = "UPDATE unsubscribe_keys SET sealed_key = zeroblob(length(sealed_key))";
    store.tamper(GLOBAL, damaged).await.expect("written");
    let keys = keys_of(store).await;
    assert_eq!(check(&keys, &sent), None);
    assert_eq!(token(&keys, 1).key_version(), sent.key_version() + 1);
    server.stop().await;
}

#[tokio::test]
async fn a_recipient_is_known_once_to_each_identity_and_dated_once_a_day() {
    let site = Site::new("recipients-known");
    let server = site.first_start().await;
    let (news, shop) = (
        server.list_identity("news").await,
        server.list_identity("shop").await,
    );
    server
        .know(news, AT, &[RECIPIENT, "b@example.net", "USER@example.NET"])
        .await;
    server.know(shop, AT, &[RECIPIENT]).await;
    assert_eq!(server.dates().await, [(1, AT), (2, AT), (3, AT)]);
    let by_address = server.known(2).await.expect("known");
    assert_eq!(by_address.identity, news);
    assert_eq!(by_address.address, key(RECIPIENT));
    assert_eq!(server.known(3).await.expect("known").identity, shop);

    server
        .know(news, AT + DAY_MS - 1, &[RECIPIENT, "c@example.net"])
        .await;
    assert_eq!(
        server.dates().await,
        [(1, AT), (2, AT), (3, AT), (4, AT + DAY_MS - 1)]
    );
    server.know(news, AT + DAY_MS, &[RECIPIENT]).await;
    assert_eq!(server.dates().await[1], (2, AT + DAY_MS));

    let asked = vec![
        key("c@example.net"),
        key("nobody@example.net"),
        key(RECIPIENT),
    ];
    let listed = async |identity| {
        let identities = &server.identities;
        let listed = identities.list_recipients(&server.store, identity, asked.clone());
        listed.await.expect("read")
    };
    let of_news = ListRecipients::Of(vec![Some(recipient(4)), None, Some(recipient(2))]);
    assert_eq!(listed(news).await, of_news);
    let transactional = server.identity("receipts").await;
    assert_eq!(listed(transactional).await, ListRecipients::NotListMail);

    let shown = format!("{by_address:?}");
    assert!(!shown.contains("xample"), "{shown}");

    // With the identity; and no id is ever given again.
    server.delete("news").await.expect("deleted");
    assert_eq!(server.dates().await, [(3, AT)]);
    assert_eq!(listed(news).await, ListRecipients::NotListMail);
    server.know(shop, AT, &["d@example.net"]).await;
    assert_eq!(server.dates().await, [(3, AT), (5, AT)]);
    server.stop().await;
}

/// A link works as long after the last message as its key does.
#[tokio::test]
async fn whoever_was_not_written_to_for_half_a_year_is_forgotten_in_steps() {
    let site = Site::new("recipients-prune");
    let server = site.first_start().await;
    let news = server.list_identity("news").await;
    // The one written to last is no date of the future.
    let old = AT - 1;
    server.know(news, old, &[RECIPIENT]).await;
    let last = old + milliseconds(SENDING_RECIPIENT_RETENTION + SENDING_RECIPIENT_DATED_EVERY);
    let prune = async |now| {
        let before = server.ops().await;
        let pruned = prune_known_recipients(&server.store, now).await;
        pruned.expect("pruned");
        server.ops().await - before
    };
    assert_eq!(prune(last).await, 0, "nothing to do writes nothing");
    assert!(server.known(1).await.is_some());

    let many = i64::from(SENDING_RECIPIENTS_PER_PRUNE);
    let id = news.allocated().get();
    let fill = format!(
        "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {many})
         INSERT INTO sending_recipients (identity, address, recipient, submitted_at)
         SELECT {id}, printf('a%06d@example.net', i), printf('a%06d@example.net', i), {old} FROM n"
    );
    server.store.tamper(QUEUE, fill).await.expect("filled");
    server.know(news, AT, &["new@example.net"]).await;
    assert_eq!(prune(last + 1).await, 2, "two commits");
    assert_eq!(server.count_in_queue(RECIPIENTS).await, 1);
    server.stop().await;
}

/// A clock that was ahead would have them kept for as much longer.
#[tokio::test]
async fn whoever_has_a_date_of_the_future_has_that_of_today_once_recipients_are_pruned() {
    let site = Site::new("recipients-ahead");
    let server = site.first_start().await;
    let news = server.list_identity("news").await;
    let wall = server.store.wall_time_unix_ms().expect("open");
    let day = milliseconds(SENDING_RECIPIENT_DATED_EVERY);
    let to = ["a@example.net", "b@example.net", "c@example.net"];
    for (address, at) in to.iter().zip([wall - day, wall, wall + 1_000 * day]) {
        server.know(news, at, &[address]).await;
    }
    for commits in [1, 0] {
        let before = server.ops().await;
        let pruned = prune_known_recipients(&server.store, wall).await;
        pruned.expect("pruned");
        assert_eq!(server.ops().await - before, commits);
        let expected = [(1, wall - day), (2, wall), (3, wall)];
        assert_eq!(server.dates().await, expected);
    }
    server.stop().await;
}

impl Server {
    async fn count_in_queue(&self, table: &str) -> i64 {
        let sql = format!("SELECT count(*) FROM {table}");
        let read = self.store.read(QUEUE, move |connection| {
            connection.query_row(&sql, [], |row| row.get(0))
        });
        read.await.expect("read")
    }
}

#[tokio::test]
async fn an_unsubscribe_has_no_end_and_gives_way_to_no_bounce() {
    let site = Site::new("unsubscribe-entry");
    let server = site.first_start().await;
    let news = server.list_identity("news").await;
    server.know(news, AT, &[RECIPIENT, "b@example.net"]).await;
    // Of a bounce, and of nothing.
    server
        .suppress(&refused(news, "b@example.net", 7), at(AT))
        .await;
    let far = at(i64::MAX - 1);
    for (number, address) in [(1, "b@example.net"), (2, RECIPIENT)] {
        assert_eq!(server.unsubscribe(number, AT + 5).await, Unsubscribed::Now);
        let before = server.ops().await;
        assert_eq!(
            server.unsubscribe(number, AT + 9).await,
            Unsubscribed::Before
        );
        assert_eq!(server.ops().await, before, "nothing is written again");

        let entry = server.find(news, address, far).await.expect("there");
        assert_eq!(entry.cause, SuppressionCause::Unsubscribed);
        assert_eq!(entry.recipient, address);
        assert_eq!((entry.at_unix_ms, entry.expires_at_unix_ms), (AT + 5, None));
        assert_eq!(entry.delivery, delivery(number + 100));
        // Nothing stays of the answer of the bounce.
        assert_eq!(
            (entry.code, entry.enhanced, entry.answer),
            (None, None, None)
        );

        let _ = server.submit(&refused(news, address, 8), at(AT + 20)).await;
        let after = server.find(news, address, far).await.expect("there");
        assert_eq!(after.cause, SuppressionCause::Unsubscribed);
    }
    prune_suppressions(&server.store, far)
        .await
        .expect("pruned");
    assert_eq!(server.rows().await.len(), 2);

    // An Administrator takes them off, and the same link works again.
    assert!(server.remove("news", RECIPIENT).await.expect("removed"));
    assert_eq!(server.find(news, RECIPIENT, at(AT)).await, None);
    assert_eq!(server.unsubscribe(2, AT + 30).await, Unsubscribed::Now);

    server.suspend("news").await.expect("suspended");
    assert_eq!(server.unsubscribe(2, AT + 40).await, Unsubscribed::Before);
    assert!(server.remove("news", RECIPIENT).await.expect("removed"));
    assert_eq!(server.unsubscribe(2, AT + 50).await, Unsubscribed::Now);

    let known = server.known(2).await.expect("known");
    server.delete("news").await.expect("deleted");
    assert_eq!(server.rows().await, []);
    assert_eq!(server.known(2).await, None);
    // A request that had looked before.
    let (identities, store) = (&server.identities, &server.store);
    let late = identities.unsubscribe(store, known, delivery(1), AT, |_| ());
    assert_eq!(late.await.expect("read"), Unsubscribed::NotKnown);
    assert_eq!(server.rows().await, []);
    server.stop().await;
}

/// Both looked before either wrote: the writer has the first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_at_once_one_writes_and_both_have_their_answer() {
    let site = Site::new("unsubscribe-race");
    let server = site.first_start().await;
    let news = server.list_identity("news").await;
    server.know(news, AT, &[RECIPIENT]).await;
    let store = &server.store;
    store.arm_pause(POINT).expect("armed");
    let before = server.ops().await;
    {
        let mut first = std::pin::pin!(server.unsubscribe(1, AT));
        held(store, first.as_mut()).await;
        let release = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            store.release_pause(POINT).expect("released");
        };
        let (first, second, ()) = tokio::join!(first, server.unsubscribe(1, AT + 1), release);
        assert_eq!((first, second), (Unsubscribed::Now, Unsubscribed::Before));
    }
    assert_eq!(server.ops().await - before, 1);
    let entry = server.find(news, RECIPIENT, at(AT)).await.expect("there");
    assert_eq!(entry.at_unix_ms, AT);
    server.stop().await;
}

/// Each order, forced: the one of a pruned recipient counts if it had looked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prune_or_a_deletion_meanwhile_leaves_no_half() {
    let site = Site::new("unsubscribe-meanwhile");
    let server = site.first_start().await;
    let store = &server.store;
    let news = server.list_identity("news").await;
    server.know(news, AT, &[RECIPIENT]).await;
    let over = AT + 2 * milliseconds(SENDING_RECIPIENT_RETENTION);
    store.arm_pause(POINT).expect("armed");
    {
        let mut pruned = std::pin::pin!(prune_known_recipients(store, over));
        held(store, pruned.as_mut()).await;
        let release = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            store.release_pause(POINT).expect("released");
        };
        let (pruned, asked, ()) = tokio::join!(pruned, server.unsubscribe(1, AT), release);
        pruned.expect("pruned");
        assert_eq!(asked, Unsubscribed::Now);
    }
    assert_eq!(server.known(1).await, None);
    assert!(server.find(news, RECIPIENT, at(AT)).await.is_some());

    server.know(news, AT, &["b@example.net"]).await;
    store.arm_pause(POINT).expect("armed");
    {
        let mut asked = std::pin::pin!(server.unsubscribe(2, AT));
        held(store, asked.as_mut()).await;
        let release = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            store.release_pause(POINT).expect("released");
        };
        let (asked, deleted, ()) = tokio::join!(asked, server.delete("news"), release);
        assert_eq!(asked, Unsubscribed::Now);
        deleted.expect("deleted");
    }
    assert_eq!(server.rows().await, [], "no entry outlives its identity");
    server.stop().await;
}

/// What is to be said of the unsubscribe elsewhere comes with it or not at all.
#[tokio::test]
async fn what_goes_with_an_unsubscribe_is_asked_for_when_it_is_written_alone() {
    let site = Site::new("unsubscribe-also");
    let server = site.first_start().await;
    let news = server.list_identity("news").await;
    server.know(news, AT, &[RECIPIENT]).await;
    let (mut asked, known) = (0, server.known(1).await.expect("known"));
    for _ in 0..2 {
        let (identities, store) = (&server.identities, &server.store);
        let done = identities.unsubscribe(store, known.clone(), delivery(1), AT, |batch| {
            asked += 1;
            let other = KnowRecipients::of(news, AT, ["b@example.net"]).expect("one");
            batch.push::<crate::IdentityFamily>(IdentityOp::KnowRecipients(Box::new(other)));
        });
        done.await.expect("written");
    }
    assert_eq!(asked, 1);
    assert!(server.known(2).await.is_some());

    // And a store that fails has neither.
    let fails = "CREATE TRIGGER fails BEFORE INSERT ON sending_recipients
                 BEGIN SELECT RAISE(ABORT, 'no'); END";
    server.know(news, AT, &["c@example.net"]).await;
    server.store.tamper(QUEUE, fails).await.expect("written");
    let known = server.known(3).await.expect("known");
    let (identities, store) = (&server.identities, &server.store);
    let done = identities.unsubscribe(store, known, delivery(1), AT, |batch| {
        let other = KnowRecipients::of(news, AT, ["d@example.net"]).expect("one");
        batch.push::<crate::IdentityFamily>(IdentityOp::KnowRecipients(Box::new(other)));
    });
    assert!(matches!(done.await, Err(StoreError::OpFailed { .. })));
    assert_eq!(server.find(news, "c@example.net", at(AT)).await, None);
    server.stop().await;
}

/// Nor does one to those who are dated already.
#[tokio::test]
async fn a_message_without_an_address_to_note_notes_nothing() {
    let site = Site::new("recipients-none");
    let server = site.first_start().await;
    let news = server.list_identity("news").await;
    for recipients in [&[][..], &["user@[192.0.2.1]"]] {
        let know = KnowRecipients::of(news, AT, recipients.iter().copied());
        assert_eq!(know, None);
    }
    // Everyone was written to today: an op that changes nothing.
    server.know(news, AT, &[RECIPIENT]).await;
    server.know(news, AT, &[RECIPIENT]).await;
    assert_eq!(server.dates().await, [(1, AT)]);
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    let know = KnowRecipients::of(news, AT + DAY_MS, [RECIPIENT]).expect("one");
    batch.push::<crate::IdentityFamily>(IdentityOp::KnowRecipients(Box::new(know)));
    server.store.submit(QUEUE, batch).await.expect("committed");
    assert_eq!(server.dates().await, [(1, AT + DAY_MS)]);
    server.stop().await;
}
