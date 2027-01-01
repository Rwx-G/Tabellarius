//! The Suppression lists over a real store: what puts a recipient there, until
//! when it counts, how it is found and taken off, and that a list goes with its
//! identity, whatever fails in between.

use std::num::NonZeroU64;
use std::time::Duration;

use tabellarius_store::{Batch, DatabaseName, Store, StoreError, WalSync};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{
    DELIVERY_REPORT_ANSWER_MAX_BYTES, SUPPRESSION_LIST_RETENTION, SUPPRESSIONS_PER_PAGE,
    SUPPRESSIONS_PER_PRUNE, SUPPRESSIONS_READ_PER_PAGE,
};

use crate::ops::number;
use crate::suppression_ops::{ONE, STATEMENTS, intent_id};
use crate::tests::{AT, POINT, Server, Site, held, named, new, peer};
use crate::{
    ChangeError, DeleteSuppressionList, Failure, IdentityFamily, IdentityOp, OfIdentity, Refusal,
    RemoveSuppressionList, Suppression, SuppressionCause, SuppressionError, SuppressionPeriod,
    SuppressionQuery, prune_suppressions, recipient_ops, remove_deleted_lists, unsubscribe_ops,
};

pub(crate) const QUEUE: DatabaseName = DatabaseName::Queue;
pub(crate) const RECIPIENT: &str = "User@example.net";

pub(crate) fn at(now_unix_ms: i64) -> SuppressionPeriod {
    SuppressionPeriod {
        now_unix_ms,
        lasts: SUPPRESSION_LIST_RETENTION,
    }
}

pub(crate) fn delivery(number: u64) -> DeliveryId {
    DeliveryId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

pub(crate) fn refused(identity: SendingIdentityId, recipient: &str, number: u64) -> Failure<'_> {
    Failure {
        identity,
        recipient,
        cause: SuppressionCause::InvalidAddress,
        delivery: delivery(number),
        code: Some(550),
        enhanced: Some("5.1.1".to_owned()),
        answer: Some("No such user"),
    }
}

pub(crate) fn key(address: &str) -> AddressKey {
    AddressKey::of(address).expect("an address")
}

pub(crate) async fn submit(store: &Store, op: IdentityOp) {
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    batch.push::<IdentityFamily>(op);
    store.submit(QUEUE, batch).await.expect("committed");
}

impl Server {
    /// The identity `name`, created.
    pub(crate) async fn identity(&self, name: &str) -> SendingIdentityId {
        self.create(new(name)).await.expect("created");
        self.get(name).expect("there").0
    }

    pub(crate) async fn submit(
        &self,
        failure: &Failure<'_>,
        period: SuppressionPeriod,
    ) -> Result<(), StoreError> {
        let batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
        let failures = std::slice::from_ref(failure);
        self.identities
            .submit_failures(&self.store, batch, failures, period)
            .await
            .map(|_| ())
    }

    pub(crate) async fn suppress(&self, failure: &Failure<'_>, period: SuppressionPeriod) {
        self.submit(failure, period).await.expect("committed");
    }

    /// How many ops `queue.db` has.
    pub(crate) async fn ops(&self) -> i64 {
        let read = self.store.read(QUEUE, |connection| {
            connection.query_row("SELECT count(*) FROM oplog", [], |row| row.get(0))
        });
        read.await.expect("read")
    }

    pub(crate) async fn find(
        &self,
        id: SendingIdentityId,
        address: &str,
        period: SuppressionPeriod,
    ) -> Option<Suppression> {
        let found = self
            .identities
            .suppression(&self.store, id, &key(address), period)
            .await;
        found.expect("read")
    }

    pub(crate) async fn remove(&self, name: &str, address: &str) -> Result<bool, ChangeError> {
        self.identities
            .remove_suppression(&self.store, peer(), AT, named(name), key(address), at(AT))
            .await
    }

    /// The identities and addresses of every row, whether or not it counts.
    pub(crate) async fn rows(&self) -> Vec<(i64, String)> {
        let sql = "SELECT identity, address FROM sending_suppressions ORDER BY 1, 2";
        let read = self.store.read(QUEUE, move |connection| {
            let mut select = connection.prepare(sql)?;
            let rows = select.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        });
        read.await.expect("read")
    }

    pub(crate) async fn entries(&self, action: &'static str) -> i64 {
        let read = self.store.read(DatabaseName::Global, move |connection| {
            let sql = "SELECT count(*) FROM audit_entries WHERE action = ?1";
            connection.query_row(sql, [action], |row| row.get(0))
        });
        read.await.expect("read")
    }
}

/// What a page shows: the recipients.
fn recipients(entries: &[Suppression]) -> Vec<&str> {
    entries.iter().map(|entry| &*entry.recipient).collect()
}

#[tokio::test]
async fn an_entry_is_that_of_one_identity_whatever_the_case_and_has_its_answer() {
    let site = Site::new("suppress");
    let server = site.first_start().await;
    let (shop, news) = (server.identity("shop").await, server.identity("news").await);
    server.suppress(&refused(shop, RECIPIENT, 7), at(AT)).await;

    let found = server.find(shop, "USER@Example.NET", at(AT)).await;
    let expected = Suppression {
        recipient: RECIPIENT.to_owned(),
        cause: SuppressionCause::InvalidAddress,
        delivery: delivery(7),
        code: Some(550),
        enhanced: Some("5.1.1".to_owned()),
        answer: Some("No such user".to_owned()),
        at_unix_ms: AT,
        expires_at_unix_ms: Some(at(AT).expiry_unix_ms(AT)),
    };
    assert_eq!(found, Some(expected.clone()));
    assert_eq!(server.find(news, RECIPIENT, at(AT)).await, None);
    // Another tag is another address.
    let tagged = server.find(shop, "user+a@example.net", at(AT)).await;
    assert_eq!(tagged, None);

    // The first one stays.
    server
        .suppress(&refused(shop, "user@example.net", 8), at(AT + 5))
        .await;
    let found = server.find(shop, RECIPIENT, at(AT + 5)).await;
    assert_eq!(found.as_ref(), Some(&expected));

    // Neither shows in a log.
    let op = refused(shop, RECIPIENT, 7).op(at(AT)).expect("an op");
    let shown = format!("{expected:?} {op:?}");
    assert!(!shown.contains("xample") && !shown.contains("No such user"));
    server.stop().await;

    let server = site.start().await;
    assert_eq!(
        server.find(shop, RECIPIENT, at(AT)).await,
        Some(expected),
        "after a restart"
    );
    server.stop().await;
}

#[tokio::test]
async fn what_an_answer_holds_is_cut_and_on_one_line() {
    let site = Site::new("suppress-cut");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let long = format!("a\r\n{}", "\u{e9}".repeat(DELIVERY_REPORT_ANSWER_MAX_BYTES));
    let failure = Failure {
        answer: Some(&long),
        ..refused(shop, RECIPIENT, 1)
    };
    server.suppress(&failure, at(AT)).await;
    let found = server.find(shop, RECIPIENT, at(AT)).await;
    let answer = found.and_then(|found| found.answer).expect("kept");
    assert!(!answer.contains(['\r', '\n']), "{answer}");
    let room = DELIVERY_REPORT_ANSWER_MAX_BYTES - answer.len();
    assert!(room < '\u{e9}'.len_utf8(), "no more is cut than has to be");
    server.stop().await;
}

/// The setting in force counts, for the entries that are there too.
#[tokio::test]
async fn an_entry_counts_for_the_time_that_is_set_pruned_or_not() {
    let site = Site::new("suppress-period");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    server.suppress(&refused(shop, RECIPIENT, 1), at(AT)).await;
    let end = at(AT).expiry_unix_ms(AT);
    assert!(server.find(shop, RECIPIENT, at(end - 1)).await.is_some());
    assert_eq!(server.find(shop, RECIPIENT, at(end)).await, None);

    let listed = async |period| {
        let query = SuppressionQuery::default();
        let page = server
            .identities
            .suppressions(&server.store, shop, query, period)
            .await;
        page.expect("read").entries.len()
    };
    assert_eq!((listed(at(end - 1)).await, listed(at(end)).await), (1, 0));

    let shorter = SuppressionPeriod {
        now_unix_ms: AT + 1_000,
        lasts: Duration::from_secs(1),
    };
    assert_eq!(server.find(shop, RECIPIENT, shorter).await, None);
    assert_eq!(server.rows().await.len(), 1, "not pruned yet");

    // One that expired gives its place, though it is there still.
    server.suppress(&refused(shop, RECIPIENT, 2), at(end)).await;
    let found = server.find(shop, RECIPIENT, at(end)).await;
    assert_eq!(found.expect("there").delivery, delivery(2));
    server.stop().await;
}

#[tokio::test]
async fn what_expired_is_pruned_in_several_commits_and_nothing_else_is() {
    let site = Site::new("suppress-prune");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let many = i64::from(SUPPRESSIONS_PER_PRUNE) + 1;
    fill(&server.store, shop, many, AT - 1).await;
    server.suppress(&refused(shop, RECIPIENT, 1), at(AT)).await;
    let now = at(at(AT).expiry_unix_ms(AT - 1));
    let before = server.ops().await;
    prune_suppressions(&server.store, now)
        .await
        .expect("pruned");
    assert_eq!(server.rows().await.len(), 1);
    let after = server.ops().await;
    assert_eq!(after - before, 2, "two commits");
    prune_suppressions(&server.store, now)
        .await
        .expect("pruned");
    assert_eq!(server.ops().await, after, "nothing to do writes nothing");
    server.stop().await;
}

/// Puts `many` rows on the list of `id`, all made at `time`.
async fn fill(store: &Store, id: SendingIdentityId, many: i64, time: i64) {
    let id = id.allocated().get();
    let sql = format!(
        "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {many})
         INSERT INTO sending_suppressions (identity, address, recipient, cause, delivery, at)
         SELECT {id}, printf('a%06d@example.net', i), printf('A%06d@example.net', i), 1, i, {time}
         FROM n"
    );
    store.tamper(QUEUE, sql).await.expect("filled");
}

#[tokio::test]
async fn a_list_is_read_in_pages_and_searched_by_a_part_of_an_address() {
    let site = Site::new("suppress-pages");
    let server = site.first_start().await;
    let (shop, news) = (server.identity("shop").await, server.identity("news").await);
    let many = i64::try_from(SUPPRESSIONS_READ_PER_PAGE).expect("small") + 3;
    fill(&server.store, shop, many, AT).await;
    for (id, recipient) in [
        (shop, "Zoe@B\u{fc}cher.example"),
        (shop, "zoo@example.com"),
        (news, "other@example.com"),
    ] {
        server.suppress(&refused(id, recipient, 1), at(AT)).await;
    }
    let read = async |part: Option<&str>, after: Option<String>| {
        let part = part.map(str::to_owned);
        let query = SuppressionQuery { part, after };
        let page = server
            .identities
            .suppressions(&server.store, shop, query, at(AT))
            .await;
        page.expect("read")
    };
    let (mut seen, mut after) = (Vec::new(), None);
    loop {
        let page = read(None, after).await;
        assert!(page.entries.len() <= SUPPRESSIONS_PER_PAGE);
        seen.extend(page.entries.iter().map(|entry| entry.recipient.clone()));
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    let all = server.rows().await;
    assert_eq!(seen.len(), all.len() - 1, "each once, and none of `news`");
    assert!(seen.is_sorted_by_key(|recipient| key(recipient).as_str().to_owned()));

    // Nothing in the first page it looks at, and the rest after.
    let first = read(Some("ZO"), None).await;
    assert!(first.entries.is_empty());
    let second = read(Some("ZO"), first.next).await;
    assert_eq!(
        recipients(&second.entries),
        ["Zoe@B\u{fc}cher.example", "zoo@example.com"]
    );
    assert_eq!(second.next, None);
    // By either form of a domain.
    for part in ["b\u{fc}cher", "xn--bcher"] {
        let found = read(Some(part), Some("y".to_owned())).await;
        assert_eq!(recipients(&found.entries).len(), 1, "{part}");
    }
    // It is no pattern.
    assert!(
        read(Some("z%"), Some("y".to_owned()))
            .await
            .entries
            .is_empty()
    );
    server.stop().await;
}

/// A page that ends with the list says so.
#[tokio::test]
async fn a_list_of_just_one_page_has_no_other() {
    let site = Site::new("suppress-one-page");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let many = i64::try_from(SUPPRESSIONS_PER_PAGE).expect("small");
    fill(&server.store, shop, many, AT).await;
    let query = SuppressionQuery::default();
    let page = server
        .identities
        .suppressions(&server.store, shop, query, at(AT))
        .await;
    let page = page.expect("read");
    assert_eq!(page.entries.len(), SUPPRESSIONS_PER_PAGE);
    assert_eq!(page.next, None);
    server.stop().await;
}

/// What is recorded of a removal.
const REMOVED: &str = "sending_identity.suppression.remove";

#[tokio::test]
async fn a_removal_is_recorded_and_a_new_failure_puts_the_recipient_back() {
    let site = Site::new("suppress-remove");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    assert!(!server.remove("shop", RECIPIENT).await.expect("read"));
    assert_eq!(server.entries(REMOVED).await, 0, "nothing changed");
    let refusal = server.remove("nobody", RECIPIENT).await;
    assert!(matches!(
        refusal,
        Err(ChangeError::Refused(Refusal::NoneSuch { .. }))
    ));

    server.suppress(&refused(shop, RECIPIENT, 9), at(AT)).await;
    assert!(
        server
            .remove("shop", "user@EXAMPLE.net")
            .await
            .expect("removed")
    );
    assert_eq!(server.rows().await, []);
    assert_eq!(server.entries(REMOVED).await, 1);
    let named_by = server.store.read(DatabaseName::Global, |connection| {
        let sql = "SELECT old_value FROM audit_entries ORDER BY rowid DESC LIMIT 1";
        connection.query_row(sql, [], |row| row.get::<_, String>(0))
    });
    assert_eq!(named_by.await.expect("read"), delivery(9).to_string());

    server.suppress(&refused(shop, RECIPIENT, 10), at(AT)).await;
    assert!(server.find(shop, RECIPIENT, at(AT)).await.is_some());

    // One that expired is not listed, so there is nothing to remove.
    let later = at(at(AT).expiry_unix_ms(AT));
    let removed = server.identities.remove_suppression(
        &server.store,
        peer(),
        AT,
        named("shop"),
        key(RECIPIENT),
        later,
    );
    assert!(!removed.await.expect("read"));
    server.stop().await;
}

#[tokio::test]
async fn a_removal_that_the_audit_log_did_not_record_changes_nothing() {
    let site = Site::new("suppress-unrecorded");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    server.suppress(&refused(shop, RECIPIENT, 1), at(AT)).await;
    let global = DatabaseName::Global;
    let rename = "ALTER TABLE audit_entries RENAME TO hidden";
    server.store.tamper(global, rename).await.expect("renamed");
    let removed = server.remove("shop", RECIPIENT).await;
    assert!(matches!(removed, Err(ChangeError::Store(_))), "{removed:?}");
    assert!(server.find(shop, RECIPIENT, at(AT)).await.is_some());
    let rename = "ALTER TABLE hidden RENAME TO audit_entries";
    server.store.tamper(global, rename).await.expect("renamed");
    server.stop().await;
}

/// The commit fails at its last sync, so the next start may find it.
#[tokio::test]
async fn a_removal_that_may_be_stored_is_not_said_to_be_refused() {
    let site = Site::new("suppress-unknown");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    server.suppress(&refused(shop, RECIPIENT, 1), at(AT)).await;
    server
        .store
        .fail_wal_sync(QUEUE, WalSync::File)
        .expect("open");
    let removed = server.remove("shop", RECIPIENT).await;
    assert!(
        matches!(&removed, Err(ChangeError::Unknown(error))
            if matches!(**error, StoreError::CommitUnknown { .. })),
        "{removed:?}"
    );
}

#[tokio::test]
async fn an_address_that_no_lookup_finds_makes_no_entry() {
    let site = Site::new("suppress-none");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let gone = server.identity("gone").await;
    server.delete("gone").await.expect("deleted");
    for failure in [
        refused(shop, "user@[192.0.2.1]", 1),
        refused(gone, RECIPIENT, 1),
    ] {
        // There was nothing else in the batch.
        let submitted = server.submit(&failure, at(AT)).await;
        assert!(matches!(submitted, Err(StoreError::EmptyBatch)));
    }
    server.stop().await;
}

/// A failure waits for no other one, and a change waits for them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failures_share_the_turn_that_a_change_takes_alone() {
    let site = Site::new("suppress-shared");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let failure = refused(shop, RECIPIENT, 1);
    server.store.arm_pause(POINT).expect("armed");
    {
        let mut first = std::pin::pin!(server.submit(&failure, at(AT)));
        held(&server.store, first.as_mut()).await;
        let turn = &server.identities.state().turn;
        assert!(turn.try_read().is_ok(), "another failure goes on");
        assert!(turn.try_write().is_err(), "no identity goes");
        server.store.release_pause(POINT).expect("released");
        first.await.expect("committed");
        assert!(turn.try_write().is_ok());
    }
    server.stop().await;
}

/// The clock ran ahead, its time was written down, and it was set right.
#[tokio::test]
async fn an_entry_of_the_future_lasts_no_longer_than_one_made_now() {
    let site = Site::new("suppress-future");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let end = at(AT).expiry_unix_ms(AT);
    let ahead = at(end + 1_000);
    server.suppress(&refused(shop, RECIPIENT, 1), ahead).await;
    // More than one commit dates.
    let many = i64::from(SUPPRESSIONS_PER_PRUNE) + 1;
    fill(&server.store, shop, many, ahead.now_unix_ms).await;
    let found = server.find(shop, RECIPIENT, at(AT)).await;
    assert_eq!(found.expect("it counts").expires_at_unix_ms, Some(end));
    prune_suppressions(&server.store, at(AT))
        .await
        .expect("pruned");
    let left = i64::try_from(server.rows().await.len());
    assert_eq!(left, Ok(many + 1), "none expired");
    let found = server.find(shop, RECIPIENT, at(end - 1)).await;
    assert_eq!(found.expect("it counts").expires_at_unix_ms, Some(end));
    assert_eq!(server.find(shop, RECIPIENT, at(end)).await, None);
    prune_suppressions(&server.store, at(end))
        .await
        .expect("pruned");
    assert_eq!(server.rows().await, [], "every one was dated");
    server.stop().await;
}

/// As a host that starts in 1970, until it asked what time it is.
#[tokio::test]
async fn a_clock_that_is_behind_for_a_while_takes_no_entry_away() {
    let site = Site::new("suppress-behind");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    server.suppress(&refused(shop, RECIPIENT, 1), at(AT)).await;
    let before = server.ops().await;
    prune_suppressions(&server.store, at(0))
        .await
        .expect("nothing to do");
    assert_eq!(server.ops().await, before);
    let found = server.find(shop, RECIPIENT, at(AT + 1)).await;
    assert_eq!(found.expect("it counts").at_unix_ms, AT);
    server.stop().await;
}

/// A clock that runs ahead ends no entry: the store did not write its time.
#[tokio::test]
async fn the_moment_is_the_time_the_store_deletes_by() {
    let site = Site::new("suppress-moment");
    let server = site.first_start().await;
    let ahead = at(AT).expiry_unix_ms(AT);
    let moment = || {
        let now = SuppressionPeriod::now(&server.store, ahead, SUPPRESSION_LIST_RETENTION);
        now.expect("open").now_unix_ms
    };
    assert_eq!(moment(), ahead, "nothing is written down yet");
    server.store.maintain(&NoAlerts).await.expect("maintained");
    assert_eq!(moment(), AT);
    server.stop().await;
}

#[tokio::test]
async fn a_list_goes_with_its_identity_and_the_next_of_that_name_has_none() {
    let site = Site::new("suppress-delete");
    let server = site.first_start().await;
    let (shop, news) = (server.identity("shop").await, server.identity("news").await);
    for id in [shop, news] {
        server.suppress(&refused(id, RECIPIENT, 1), at(AT)).await;
    }
    server.delete("shop").await.expect("deleted");
    let rows = server.rows().await;
    assert_eq!(rows.len(), 1);
    assert!(server.find(news, RECIPIENT, at(AT)).await.is_some());
    let again = server.identity("shop").await;
    assert_ne!(again, shop);
    assert_eq!(server.find(again, RECIPIENT, at(AT)).await, None);
    server.stop().await;
}

/// A step of the removal of a list is an op on the entries, and one on the
/// recipients known.
const TABLES: i64 = 2;

/// The identity is gone for its callers, and so is its list. What is left goes
/// in the background of the next start, as after a kill between two commits,
/// and a few rows at a time.
#[tokio::test]
async fn a_list_whose_removal_stopped_counts_no_more_and_goes_in_steps() {
    let site = Site::new("suppress-half");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let many = 2 * i64::from(SUPPRESSIONS_PER_PRUNE) + 1;
    fill(&server.store, shop, many, AT).await;
    let rename = async |from, to| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        server.store.tamper(QUEUE, sql).await.expect("renamed");
    };
    rename("sending_suppressions", "hidden").await;
    server.delete("shop").await.expect("deleted");
    assert_eq!(server.get("shop"), None);
    rename("hidden", "sending_suppressions").await;
    server.stop().await;

    let server = site.start().await;
    let left = i64::try_from(server.rows().await.len());
    assert_eq!(left, Ok(many), "it holds no start back");
    let left = server.find(shop, "a000001@example.net", at(AT)).await;
    assert_eq!(left, None, "the identity is gone");
    let query = SuppressionQuery::default();
    let page = server
        .identities
        .suppressions(&server.store, shop, query, at(AT));
    assert!(page.await.expect("read").entries.is_empty());

    let before = server.ops().await;
    remove_deleted_lists(&server.store).await.expect("removed");
    assert_eq!(server.rows().await, []);
    assert_eq!(server.ops().await - before, 3 * TABLES, "one for each step");
    remove_deleted_lists(&server.store)
        .await
        .expect("nothing to do");
    assert_eq!(server.ops().await - before, 3 * TABLES);
    let flows = server
        .store
        .owned_flows::<RemoveSuppressionList>(None)
        .await;
    assert!(flows.expect("read").is_empty(), "the flow ended");
    server.stop().await;
}

#[tokio::test]
async fn the_deletion_of_an_identity_removes_a_long_list_in_steps() {
    let site = Site::new("suppress-long");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    fill(
        &server.store,
        shop,
        i64::from(SUPPRESSIONS_PER_PRUNE) + 1,
        AT,
    )
    .await;
    let before = server.ops().await;
    server.delete("shop").await.expect("deleted");
    assert_eq!(server.rows().await, []);
    assert_eq!(server.ops().await - before, 2 * TABLES);
    server.stop().await;
}

/// The failure waits for the writer, and nobody waits for the failure: a read
/// finds the list empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failure_whose_caller_went_away_leaves_no_entry_behind() {
    let site = Site::new("suppress-dropped");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    let store = &server.store;
    start_removal(store, shop).await;
    store.arm_pause(POINT).expect("armed");
    {
        let failure = refused(shop, RECIPIENT, 1);
        let mut addition = std::pin::pin!(server.submit(&failure, at(AT)));
        held(store, addition.as_mut()).await;
    }
    let release = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        store.release_pause(POINT).expect("released");
    };
    let (removed, ()) = tokio::join!(remove_deleted_lists(store), release);
    removed.expect("removed");
    // Written after that failure, wherever it was: no read comes too early.
    let news = server.identity("news").await;
    server.suppress(&refused(news, RECIPIENT, 2), at(AT)).await;
    let rows = server.rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, number(news));
    server.stop().await;
}

/// Starts the flow of the deletion of `identity`, as one that stopped there.
async fn start_removal(store: &Store, identity: SendingIdentityId) {
    let of = OfIdentity { id: identity };
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    batch.push::<IdentityFamily>(IdentityOp::Suspend(of));
    let id = intent_id(identity).expect("an id");
    let started = store.start_owned::<RemoveSuppressionList>(id, &of, batch);
    started.await.expect("started");
}

/// The maintenance waits for both, so neither tries for ever.
#[tokio::test]
async fn what_does_not_go_is_an_error_and_no_endless_loop() {
    let site = Site::new("suppress-stuck");
    let server = site.first_start().await;
    let (shop, store) = (server.identity("shop").await, &server.store);
    let tamper = async |sql: &str| {
        let done = store.tamper(QUEUE, sql.to_owned()).await;
        done.expect("changed");
    };
    let in_time = async |clearing: &mut (dyn Future<Output = Result<(), StoreError>> + Unpin)| {
        let ended = tokio::time::timeout(Duration::from_secs(20), clearing).await;
        ended.expect("it ends")
    };
    for change in ["DELETE", "UPDATE"] {
        tamper(&format!(
            "CREATE TRIGGER stays_{change} BEFORE {change} ON sending_suppressions
             BEGIN SELECT RAISE(IGNORE); END"
        ))
        .await;
    }
    let end = at(AT).expiry_unix_ms(AT);
    let (expired, future) = (AT, end + 1);
    start_removal(store, shop).await;
    for (time, now) in [(expired, at(end)), (future, at(AT))] {
        fill(store, shop, 1, time).await;
        let pruned = in_time(&mut Box::pin(prune_suppressions(store, now))).await;
        assert!(
            matches!(pruned, Err(StoreError::NothingCleared)),
            "{pruned:?}"
        );
        let removed = in_time(&mut Box::pin(remove_deleted_lists(store))).await;
        assert!(
            matches!(removed, Err(StoreError::NothingCleared)),
            "{removed:?}"
        );
        tamper("DROP TRIGGER stays_DELETE").await;
        tamper("DELETE FROM sending_suppressions").await;
        tamper(
            "CREATE TRIGGER stays_DELETE BEFORE DELETE ON sending_suppressions
             BEGIN SELECT RAISE(IGNORE); END",
        )
        .await;
    }
    // The flow stayed open for the next round.
    let flows = store.owned_flows::<RemoveSuppressionList>(None).await;
    assert_eq!(flows.expect("read").flows.len(), 1);
    remove_deleted_lists(store).await.expect("nothing left");
    server.stop().await;
}

/// The op is made again when a stop came between it and the end of the flow.
#[tokio::test]
async fn the_removal_of_a_list_made_twice_leaves_the_others_alone() {
    let site = Site::new("suppress-twice");
    let server = site.first_start().await;
    let (shop, news) = (server.identity("shop").await, server.identity("news").await);
    for id in [shop, news] {
        server.suppress(&refused(id, RECIPIENT, 1), at(AT)).await;
        server
            .suppress(&refused(id, "b@example.net", 2), at(AT))
            .await;
    }
    let mut of_news = server.rows().await;
    of_news.retain(|(id, _)| *id == number(news));
    assert_eq!(of_news.len(), 2);
    for _ in 0..2 {
        let delete = DeleteSuppressionList {
            identity: shop,
            most: SUPPRESSIONS_PER_PRUNE,
        };
        submit(&server.store, IdentityOp::DeleteSuppressionList(delete)).await;
        assert_eq!(server.rows().await, of_news);
    }
    server.stop().await;
}

/// Each order, forced: no entry outlives its identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deletion_leaves_no_entry_added_meanwhile() {
    let site = Site::new("suppress-race");
    let server = site.first_start().await;
    let store = &server.store;
    for deletion_first in [false, true] {
        let shop = server.identity("shop").await;
        let add = async || match server.submit(&refused(shop, RECIPIENT, 1), at(AT)).await {
            Ok(()) => true,
            Err(StoreError::EmptyBatch) => false,
            Err(error) => panic!("{error}"),
        };
        store.arm_pause(POINT).expect("armed");
        let mut deletion = std::pin::pin!(server.delete("shop"));
        let mut addition = std::pin::pin!(add());
        if deletion_first {
            held(store, deletion.as_mut()).await;
        } else {
            held(store, addition.as_mut()).await;
        }
        let release = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            store.release_pause(POINT).expect("released");
        };
        let (deleted, added, ()) = tokio::join!(deletion, addition, release);
        deleted.expect("deleted");
        assert_eq!(added, !deletion_first);
        assert_eq!(server.rows().await, []);
    }
    server.stop().await;
}

/// The list is long, so what reads it all is slow for everyone.
#[tokio::test]
async fn every_statement_finds_its_rows_by_an_index_in_a_long_list() {
    const MANY: i64 = 100_000;
    let site = Site::new("suppress-plans");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    fill(&server.store, shop, MANY, AT).await;
    let found = server.find(shop, "a099999@example.net", at(AT)).await;
    assert_eq!(found.expect("there").delivery, delivery(99_999));
    let statements = STATEMENTS.iter().chain(&recipient_ops::STATEMENTS);
    for &statement in statements.chain(&unsubscribe_ops::STATEMENTS) {
        let explain = format!("EXPLAIN QUERY PLAN {statement}");
        let plan = server.store.read(QUEUE, move |connection| {
            let mut explained = connection.prepare(&explain)?;
            for parameter in 1..=explained.parameter_count() {
                explained.raw_bind_parameter(parameter, 1)?;
            }
            let (mut rows, mut plan) = (explained.raw_query(), Vec::<String>::new());
            while let Some(row) = rows.next()? {
                plan.push(row.get(3)?);
            }
            Ok(plan)
        });
        let plan = plan.await.expect("explained");
        for step in &plan {
            assert!(
                !step.starts_with("SCAN sending_") && !step.contains("TEMP B-TREE"),
                "{statement}: {plan:?}"
            );
        }
        if statement == ONE {
            let by_key = "SEARCH sending_suppressions USING PRIMARY KEY (identity=? AND address=?)";
            assert_eq!(plan, [by_key]);
        }
    }
    server.stop().await;
}

#[tokio::test]
async fn a_row_this_build_refuses_is_named_and_hides_no_address() {
    let site = Site::new("suppress-rows");
    let server = site.first_start().await;
    let shop = server.identity("shop").await;
    for (change, named) in [
        ("cause = 200", "cause is 200"),
        ("cause = 1, delivery = 0", "Delivery record is 0"),
    ] {
        server
            .store
            .tamper(QUEUE, "DELETE FROM sending_suppressions")
            .await
            .expect("emptied");
        server.suppress(&refused(shop, RECIPIENT, 1), at(AT)).await;
        let sql = format!("UPDATE sending_suppressions SET {change}");
        server.store.tamper(QUEUE, sql).await.expect("changed");
        let error = server
            .identities
            .suppression(&server.store, shop, &key(RECIPIENT), at(AT))
            .await;
        let error = error.expect_err("refused");
        assert!(matches!(error, SuppressionError::Row { .. }), "{error:?}");
        assert!(error.to_string().contains(named), "{error}");
        assert!(!error.to_string().contains('@'), "{error}");
    }
    server.stop().await;
}

#[test]
fn a_cause_has_a_code_and_a_name_of_its_own() {
    for cause in SuppressionCause::ALL {
        assert_eq!(SuppressionCause::of_code(cause.code()), Some(cause));
        let same = |other: &SuppressionCause| other.name() == cause.name();
        assert_eq!(
            SuppressionCause::ALL.iter().filter(|it| same(it)).count(),
            1
        );
    }
    assert_eq!(SuppressionCause::InvalidAddress.code(), 1);
    assert_eq!(SuppressionCause::of_code(0), None);
}
