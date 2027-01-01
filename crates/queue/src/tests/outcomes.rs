//! What becomes of a record: its outcomes, its end, and what is left of it.

use tabellarius_audit::AuditFamily;
use tabellarius_directory::{AccountChange, CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_store::test_families::blob_reference_statements;
use tabellarius_store::{MailboxFamily, OpFamily};
use tabellarius_types::actor::Origin;
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::{
    INBOUND_RECORD_RETENTION, INBOUND_RECORDS_PER_PAGE, INBOUND_RECORDS_PER_PRUNE,
    INBOUND_TARGETS_PER_COMMIT,
};

use super::*;
use crate::{
    OutcomeRefused, QueueOp, UnknownOutcome, count_open, delete_released_body, outcome_op, prune,
    sql, waiting,
};

const GONE: Outcome = Outcome::Dropped(DropReason::NoSuchAccount);

fn refused(result: Result<bool, QueueError>) -> OutcomeRefused {
    match result {
        Err(QueueError::Refused(refusal)) => refusal,
        other => panic!("{other:?}"),
    }
}

/// The rows of every server hold these codes.
#[test]
fn an_outcome_keeps_its_code() {
    let known: Vec<(u8, Outcome)> = (0..=u8::MAX)
        .filter_map(|code| Some((code, Outcome::try_from(code).ok()?)))
        .collect();
    assert_eq!(known, [(1, Outcome::Delivered), (2, CLOSED), (3, GONE)]);
    for (code, outcome) in known {
        assert_eq!(u8::from(outcome), code);
    }
    assert_eq!(
        Outcome::try_from(Outcome::PENDING),
        Err(UnknownOutcome(Outcome::PENDING)),
        "a target that waits has none"
    );
}

/// The accounts 1 to 3 in every order.
const ORDERS: [[u64; 3]; 6] = [
    [1, 2, 3],
    [1, 3, 2],
    [2, 1, 3],
    [2, 3, 1],
    [3, 1, 2],
    [3, 2, 1],
];

#[tokio::test]
async fn a_record_waits_for_its_last_outcome_whichever_that_is() {
    let site = Site::new("orders");
    let store = site.open().await;
    for order in ORDERS {
        // One commit each, or the first two in one.
        for together in [1, 2] {
            let id = for_many(&store, 3).await;
            let (first, rest) = order.split_at(together);
            let parts = std::iter::once(first).chain(rest.chunks(1));
            let mut set = 0;
            for part in parts {
                assert_eq!(all_open(&store).await, [id], "{order:?}, {set} set");
                assert_eq!(body_of(&store, id).await.expect("read"), b"x");
                set += part.len();
                let outcomes = part.iter().map(|&number| (account(number), GONE));
                let closed = set_outcomes(&store, system(), AT, id, outcomes).await;
                assert_eq!(closed.expect("set"), set == 3, "{order:?}, {set} set");
            }
            assert_eq!(all_open(&store).await, []);
            assert_eq!(site.files(), Vec::<String>::new());
        }
    }
}

#[tokio::test]
async fn the_last_outcome_closes_the_record_and_its_body_goes() {
    let site = Site::new("close");
    let store = site.open().await;
    let tagged = Target {
        tag: Some("shop".into()),
        ..target(1)
    };
    let id = accepted(&store, message(b"x", vec![tagged.clone(), target(2)]))
        .await
        .expect("accepted");
    let other = for_two(&store, b"another").await;

    assert!(!set(&store, id, 1, CLOSED).await.expect("set"));
    let half = found(&store, id).await;
    assert_eq!(half.state, RecordState::Open(Box::new(envelope())));
    let outcomes = |record: &InboundRecord| {
        let of = |target: &crate::RecordedTarget| (target.target.clone(), target.outcome);
        record.targets.iter().map(of).collect::<Vec<_>>()
    };
    assert_eq!(
        outcomes(&half),
        [(target(1), Some(CLOSED)), (target(2), None)],
        "the tag went with the outcome"
    );
    assert_eq!(body_of(&store, id).await.expect("still there"), b"x");

    let last = [(account(2), Outcome::Delivered)];
    let closed = set_outcomes(&store, system(), AT + 5, id, last).await;
    assert!(closed.expect("set"));
    let ended = found(&store, id).await;
    assert_eq!(ended.state, RecordState::Closed { at_unix_ms: AT + 5 });
    assert_eq!(
        outcomes(&ended),
        [
            (target(1), Some(CLOSED)),
            (target(2), Some(Outcome::Delivered))
        ]
    );
    let left: i64 = store
        .read(QUEUE, |connection| {
            connection.query_row(
                "SELECT count(*) FROM inbound_records
                 WHERE closed_at IS NOT NULL AND (body IS NOT NULL OR envelope IS NOT NULL)",
                [],
                |row| row.get(0),
            )
        })
        .await
        .expect("read");
    assert_eq!(left, 0);
    assert_eq!(site.files(), [other.to_string()]);
    assert_eq!(all_open(&store).await, [other]);
    assert!(matches!(
        body_of(&store, id).await,
        Err(QueueError::Closed { record }) if record == id
    ));
}

#[tokio::test]
async fn an_outcome_is_set_once() {
    let site = Site::new("once");
    let store = site.open().await;
    let id = for_two(&store, b"x").await;
    let unknown = InboundId::of_body(tabellarius_types::id::QueueBlobId::from_bytes([1; 32]));

    // For an open record, then for the same one closed.
    assert!(!set(&store, id, 1, Outcome::Delivered).await.expect("set"));
    for is_closed in [false, true] {
        if is_closed {
            assert!(set(&store, id, 2, CLOSED).await.expect("closed"));
        }
        let before = found(&store, id).await;
        assert_eq!(
            set(&store, id, 1, Outcome::Delivered).await.expect("same"),
            is_closed
        );
        assert_eq!(
            refused(set(&store, id, 1, CLOSED).await),
            OutcomeRefused::AlreadySet {
                record: id,
                account: account(1),
                outcome: Outcome::Delivered,
            }
        );
        assert_eq!(
            refused(set(&store, id, 3, Outcome::Delivered).await),
            OutcomeRefused::NotATarget {
                record: id,
                account: account(3),
            }
        );
        assert_eq!(found(&store, id).await, before);
    }
    for outcomes in [vec![], vec![(account(1), Outcome::Delivered)]] {
        let absent = set_outcomes(&store, system(), AT, unknown, outcomes).await;
        assert!(
            matches!(absent, Err(QueueError::NoSuchRecord { record }) if record == unknown),
            "{absent:?}"
        );
    }
    assert_eq!(record(&store, unknown).await.expect("read"), None);
}

#[tokio::test]
async fn outcomes_given_together_are_set_together() {
    let site = Site::new("together");
    let store = site.open().await;
    let id = for_two(&store, b"x").await;
    let set =
        |outcomes: Vec<(AccountId, Outcome)>| set_outcomes(&store, system(), AT, id, outcomes);
    let delivered = |number| (account(number), Outcome::Delivered);
    refused(set(vec![delivered(1), delivered(3)]).await);
    refused(set(vec![delivered(1), (account(1), CLOSED)]).await);
    assert_eq!(found(&store, id).await.targets[0].outcome, None);
    assert!(!set(vec![]).await.expect("it waits"));
    assert!(set(vec![delivered(1), delivered(2)]).await.expect("set"));
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn many_outcomes_are_set_in_several_commits() {
    let site = Site::new("parts");
    let store = site.open().await;
    let count = INBOUND_TARGETS_PER_COMMIT + 1;
    let id = for_many(&store, count).await;
    let outcomes = |last: u64| {
        (1..count as u64)
            .chain([last])
            .map(|number| (account(number), Outcome::Delivered))
    };
    let set = |last| set_outcomes(&store, system(), AT, id, outcomes(last));
    let no_target = count as u64 + 1;
    refused(set(no_target).await);
    let record = found(&store, id).await;
    let known = record
        .targets
        .iter()
        .filter(|target| target.outcome.is_some());
    assert_eq!(
        known.count(),
        INBOUND_TARGETS_PER_COMMIT,
        "one commit stands"
    );
    assert!(set(count as u64).await.expect("made again as a whole"));
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn one_of_two_last_outcomes_at_once_closes_the_record() {
    let site = Site::new("race");
    let store = site.open().await;
    for _ in 0..20 {
        let id = for_two(&store, b"x").await;
        let (one, other) = tokio::join!(
            set(&store, id, 1, Outcome::Delivered),
            set(&store, id, 2, Outcome::Delivered)
        );
        assert!(one.expect("set") | other.expect("set"));
        assert_eq!(site.files(), Vec::<String>::new());
    }
}

#[tokio::test]
async fn a_restart_finds_the_outcomes_and_what_still_waits() {
    let site = Site::new("restart");
    let store = site.open().await;
    let id = for_two(&store, b"x").await;
    set(&store, id, 1, Outcome::Delivered).await.expect("set");
    let before = found(&store, id).await;
    store.close().await.expect("closed");

    let store = site.open().await;
    assert_eq!(found(&store, id).await, before);
    assert_eq!(all_open(&store).await, [id]);
    assert_eq!(collect(&store).await, 0, "the record needs its body");
    // The flow starts over: what it did already changes nothing.
    assert!(!set(&store, id, 1, Outcome::Delivered).await.expect("same"));
    assert!(set(&store, id, 2, Outcome::Delivered).await.expect("last"));
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn the_body_a_kill_left_is_collected() {
    let site = Site::new("left");
    let store = site.open().await;
    let id = accepted(&store, message(b"x", vec![target(1)]))
        .await
        .expect("accepted");
    assert!(!delete_released_body(&store, id).await.expect("asked"));
    // The last outcome commits, and the process stops before the file goes.
    let mut batch = Batch::new(system(), Origin::Delivery, AT);
    batch.push::<QueueFamily>(outcome_op(id, account(1), Outcome::Delivered));
    let committed = store.submit(QUEUE, batch).await.expect("committed");
    assert!(matches!(
        committed.op::<QueueFamily>(0),
        Some(QueueOp::SetInboundOutcome(set)) if set.closed_record()
    ));
    store.close().await.expect("closed");
    assert!(site.body(id).exists());

    let store = site.open().await;
    assert_eq!(all_open(&store).await, []);
    assert_eq!(collect(&store).await, 1);
    assert!(!site.body(id).exists());
}

/// The call that closed the record was dropped before it deleted the body.
#[tokio::test]
async fn outcomes_set_again_delete_the_body_left() {
    let site = Site::new("left-again");
    let store = site.open().await;
    let again = [vec![], vec![(account(1), Outcome::Delivered)]];
    for outcomes in again {
        let id = for_many(&store, 1).await;
        let mut batch = Batch::new(system(), Origin::Delivery, AT);
        batch.push::<QueueFamily>(outcome_op(id, account(1), Outcome::Delivered));
        store.submit(QUEUE, batch).await.expect("committed");
        assert!(site.body(id).exists());
        let closed = set_outcomes(&store, system(), AT, id, outcomes).await;
        assert!(closed.expect("set already"));
        assert!(!site.body(id).exists());
    }
}

/// The record of a flow that is still open closed by a clock that was behind,
/// so its time has passed already.
#[tokio::test]
async fn a_flow_that_finds_no_record_has_nothing_left_to_do() {
    let site = Site::new("absent");
    let store = site.open().await;
    let sent = message(b"x", vec![target(1)]);
    let (id, _) = accept(&store, system(), sent, |_, batch| {
        start_flow(&store, "flow-1", batch)
    })
    .await
    .expect("accepted");
    let retention = i64::try_from(INBOUND_RECORD_RETENTION.as_millis()).expect("small");
    let behind = AT - retention - 1;
    let delivered = || [(account(1), Outcome::Delivered)];
    let closed = set_outcomes(&store, system(), behind, id, delivered()).await;
    assert!(closed.expect("set"));
    prune(&store, AT).await.expect("pruned");

    assert_eq!(store.open_intents().await.expect("read"), 1);
    let absent = [
        body_of(&store, id).await.map(drop),
        set_outcomes(&store, system(), AT, id, delivered())
            .await
            .map(drop),
    ];
    for answer in absent {
        assert!(
            matches!(answer, Err(QueueError::NoSuchRecord { record }) if record == id),
            "{answer:?}"
        );
    }
}

#[tokio::test]
async fn the_open_records_are_listed_in_order_by_pages() {
    let site = Site::new("pages");
    let store = site.open().await;
    let mut expected = Vec::new();
    for number in 0..=INBOUND_RECORDS_PER_PAGE {
        let id = accepted(&store, message(b"", vec![target(1)]))
            .await
            .expect("accepted");
        // One in between is closed, and makes no page shorter.
        if number == 1 {
            set(&store, id, 1, CLOSED).await.expect("closed");
        } else {
            expected.push(id);
        }
    }
    let page = open_records(&store, None).await.expect("read");
    assert_eq!(page.len(), INBOUND_RECORDS_PER_PAGE);
    expected.push(for_two(&store, b"").await);
    assert_eq!(all_open(&store).await, expected);
}

/// What closed the record says so itself: here the record is gone when it is
/// looked for after the commit.
#[tokio::test]
async fn a_call_that_closed_a_record_says_so_whatever_is_read_after_it() {
    let site = Site::new("said");
    let store = site.open().await;
    let record = for_two(&store, b"x").await;
    let gone = "CREATE TRIGGER gone AFTER UPDATE OF closed_at ON inbound_records
                BEGIN DELETE FROM inbound_records WHERE position = NEW.position; END";
    store.tamper(QUEUE, gone).await.expect("open");
    let outcomes = [1, 2].map(|number| (account(number), Outcome::Delivered));
    let closed = set_outcomes(&store, system(), AT, record, outcomes).await;
    assert!(closed.expect("set"));
}

#[tokio::test]
async fn closed_records_are_pruned_once_their_time_has_passed() {
    let site = Site::new("prune");
    let store = site.open().await;
    let retention = i64::try_from(INBOUND_RECORD_RETENTION.as_millis()).expect("small");
    let mut ended = Vec::new();
    // Two of them close at the same time, on either side of the end of a
    // commit.
    for number in 0..=INBOUND_RECORDS_PER_PRUNE {
        let at = AT + i64::try_from(number.min(INBOUND_RECORDS_PER_PRUNE - 1)).expect("small");
        let id = accepted(&store, message(b"", vec![target(1)]))
            .await
            .expect("accepted");
        let outcome = [(account(1), Outcome::Delivered)];
        set_outcomes(&store, system(), at, id, outcome)
            .await
            .expect("closed");
        ended.push(id);
    }
    let open = for_two(&store, b"open").await;
    let records = async || count(&store, "inbound_records").await;
    let ops = async || count(&store, "oplog").await;

    let (all, logged) = (records().await, ops().await);
    prune(&store, AT + retention).await.expect("nothing due");
    assert_eq!((records().await, ops().await), (all, logged));

    prune(&store, AT + retention + 1).await.expect("pruned");
    assert_eq!((records().await, ops().await), (all - 1, logged + 1));
    assert_eq!(record(&store, ended[0]).await.expect("read"), None);
    assert!(record(&store, ended[1]).await.expect("read").is_some());

    prune(&store, i64::MAX).await.expect("pruned");
    assert_eq!(records().await, 1);
    assert_eq!(count(&store, "inbound_targets").await, 2);
    assert_eq!(all_open(&store).await, [open]);
    assert_eq!(body_of(&store, open).await.expect("read"), b"open");
    assert!(matches!(
        set(&store, ended[1], 1, Outcome::Delivered).await,
        Err(QueueError::NoSuchRecord { .. })
    ));
}

/// The maintenance waits for it: a prune whose commits remove nothing ends.
#[tokio::test]
async fn a_prune_that_removes_nothing_is_an_error_and_no_endless_loop() {
    let site = Site::new("prune-stuck");
    let store = site.open().await;
    let id = accepted(&store, message(b"", vec![target(1)])).await;
    let id = id.expect("accepted");
    let closed = set_outcomes(&store, system(), AT, id, [(account(1), CLOSED)]);
    closed.await.expect("closed");
    stays(&store, "DELETE", "inbound_records").await;
    let pruned = in_time(prune(&store, i64::MAX)).await;
    assert!(
        matches!(pruned, Err(StoreError::NothingCleared)),
        "{pruned:?}"
    );
}

#[tokio::test]
async fn a_backlog_of_closed_records_is_pruned_in_several_commits() {
    let site = Site::new("backlog");
    let store = site.open().await;
    let closed = INBOUND_RECORDS_PER_PRUNE + 1;
    for number in 0..closed {
        let id = accepted(&store, message(b"", vec![target(1)]))
            .await
            .expect("accepted");
        let at = AT + i64::try_from(number).expect("small");
        set_outcomes(&store, system(), at, id, [(account(1), CLOSED)])
            .await
            .expect("closed");
    }
    let logged = count(&store, "oplog").await;
    prune(&store, i64::MAX).await.expect("pruned");
    assert_eq!(count(&store, "inbound_records").await, 0);
    assert_eq!(count(&store, "oplog").await, logged + 2);
}

/// Records that closed at the same time, one of which has more targets than a
/// commit prunes, and that wait behind one that is to stay.
#[tokio::test]
async fn a_prune_is_bounded_by_the_targets_it_deletes() {
    let site = Site::new("prune-targets");
    let store = site.open().await;
    let most = INBOUND_TARGETS_PER_COMMIT;
    // In the order they close: what each commit takes.
    let commits = [
        vec![most / 2 + 1],
        vec![most / 2, most / 2],
        vec![most + 1],
        vec![1, 1],
    ];
    let mut ended = Vec::new();
    for &count in commits.iter().flatten() {
        let id = for_many(&store, count).await;
        let outcomes = (1..=count as u64).map(|number| (account(number), CLOSED));
        let closed = set_outcomes(&store, system(), AT, id, outcomes).await;
        assert!(closed.expect("set"));
        ended.push(id);
    }
    let retention = i64::try_from(INBOUND_RECORD_RETENTION.as_millis()).expect("small");
    let kept = for_many(&store, 1).await;
    set_outcomes(&store, system(), AT + 1, kept, [(account(1), CLOSED)])
        .await
        .expect("set");

    let logged = count(&store, "oplog").await;
    prune(&store, AT + retention + 1).await.expect("pruned");
    let commits = i64::try_from(commits.len()).expect("small");
    assert_eq!(count(&store, "oplog").await, logged + commits);
    for id in ended {
        assert_eq!(record(&store, id).await.expect("read"), None);
    }
    assert_eq!(found(&store, kept).await.targets.len(), 1);
    assert_eq!(count(&store, "inbound_targets").await, 1);
}

/// What runs at each start, at each tick or for each message finds its rows
/// by an index, however many records are closed.
#[tokio::test]
async fn closed_records_slow_no_search() {
    let site = Site::new("plans");
    let store = site.open().await;
    let [inbound, outbound] = QueueFamily::BLOB_REFERENCES else {
        panic!("two columns name a body");
    };
    let [names_blob, named_blobs] = blob_reference_statements(inbound);
    let [names_outbound, named_outbound] = blob_reference_statements(outbound);
    let others = [
        ("a body", &*names_blob),
        ("the bodies", &*named_blobs),
        ("a body that leaves", &*names_outbound),
        ("the bodies that leave", &*named_outbound),
        (
            "the history by status",
            "SELECT count(*) FROM delivery_records WHERE status = ?1 AND status_at >= ?2",
        ),
    ];
    // What tells an open record, or a target that waits, from the others.
    let chosen = [
        (
            sql::OPEN_RECORDS,
            "inbound_records_by_end (closed_at=? AND rowid>?)",
        ),
        (sql::CLOSED_BEFORE, "inbound_records_by_end (closed_at<?)"),
        (sql::ANOTHER_WAITS, "inbound_targets_waiting (record=?)"),
        (sql::PRUNE_RECORDS, "inbound_records_by_end (closed_at<?"),
        (sql::PRUNE_TARGETS, "inbound_records_by_end (closed_at<?"),
        (&names_blob, "inbound_records_by_body (body=?)"),
        (&named_blobs, "INDEX inbound_records_by_body"),
        (&names_outbound, "outbound_messages_by_body (body=?)"),
        (&named_outbound, "INDEX outbound_messages_by_body"),
        (sql::NEXT_DOMAIN, "outbound_recipients_by_domain (domain>?)"),
        (sql::NEXT_DOMAIN, "outbound_recipients_by_domain (domain=?)"),
        (
            sql::IN_DOMAIN,
            "outbound_recipients_by_domain (domain=? AND next_attempt_at>? AND next_attempt_at<?)",
        ),
        (
            sql::DUE_RECIPIENTS,
            "outbound_recipients_by_message (message=? AND domain=?)",
        ),
        (sql::COUNT_WAITING, "INDEX outbound_recipients_by_domain"),
        (sql::EXPIRED, "outbound_messages_by_expiry (expires_at<?)"),
        (
            sql::MESSAGES_CLOSED_BEFORE,
            "outbound_messages_by_end (closed_at<?)",
        ),
        (sql::PRUNE_MESSAGES, "outbound_messages_by_end (closed_at<?"),
        (
            sql::HISTORY_OF_RECIPIENT,
            "delivery_records_by_recipient (recipient_key=? AND submitted_at>? AND submitted_at<?)",
        ),
        (
            sql::HISTORY_OF_SUBMITTER,
            "delivery_records_by_submitter (origin=? AND submitter=? AND submitted_at>? AND submitted_at<?)",
        ),
        (
            sql::RECORDED_SINCE,
            "delivery_records_by_recipient (recipient_key=? AND submitted_at>? AND submitted_at<?)",
        ),
        (
            sql::SUPPRESSED_BEFORE,
            "delivery_records_by_status (status=? AND status_at<?)",
        ),
        (
            sql::PRUNE_SUPPRESSED,
            "delivery_records_by_status (status=? AND status_at<?)",
        ),
        (
            sql::PRUNE_SUPPRESSED_EVENTS,
            "delivery_records_by_status (status=? AND status_at<?)",
        ),
        (
            sql::ENDED_BETWEEN,
            "delivery_records_by_status (status=? AND status_at>? AND status_at<?)",
        ),
        (
            sql::HISTORY,
            "delivery_records_by_time (submitted_at>? AND submitted_at<?)",
        ),
        (
            others[4].1,
            "delivery_records_by_status (status=? AND status_at>?)",
        ),
        (
            sql::POLICIES_TO_PRUNE,
            "mta_sts_policies_by_expiry (expires_at<?)",
        ),
        (
            sql::POLICIES_TO_PRUNE,
            "mta_sts_policies_by_expiry (expires_at>?)",
        ),
        (
            sql::PRUNE_POLICIES,
            "mta_sts_policies_by_expiry (expires_at<?)",
        ),
        (
            sql::SHORTEN_POLICIES,
            "mta_sts_policies_by_expiry (expires_at>?)",
        ),
        (sql::FALLBACKS_TO_PRUNE, "tls_fallbacks_by_time (since<?)"),
        (sql::FALLBACKS_TO_PRUNE, "tls_fallbacks_by_time (since>?)"),
        (sql::PRUNE_OLD_FALLBACKS, "tls_fallbacks_by_time (since<?)"),
        (sql::PRUNE_LATE_FALLBACKS, "tls_fallbacks_by_time (since>?)"),
    ];
    for &(name, statement) in sql::ALL.iter().chain(&others) {
        let explain = format!("EXPLAIN QUERY PLAN {statement}");
        let plan: Vec<String> = store
            .read(QUEUE, move |connection| {
                let mut explained = connection.prepare(&explain)?;
                for parameter in 1..=explained.parameter_count() {
                    explained.raw_bind_parameter(parameter, 1)?;
                }
                let mut rows = explained.raw_query();
                let mut plan = Vec::new();
                while let Some(row) = rows.next()? {
                    plan.push(row.get(3)?);
                }
                Ok(plan)
            })
            .await
            .expect("explained");
        for step in &plan {
            // The indexes of the bodies have what is open alone, and so does
            // the table of the recipients that wait.
            let reads_all = [
                "inbound_",
                "outbound_",
                "delivery_",
                "sending_",
                "mta_sts_",
                "tls_",
            ]
            .iter()
            .any(|table| step.starts_with(&format!("SCAN {table}")))
                && !step.contains("_by_body")
                && !step.starts_with("SCAN outbound_recipients");
            assert!(
                !reads_all && !step.contains("TEMP B-TREE"),
                "{name}: {plan:?}"
            );
        }
        for (_, index) in chosen.iter().filter(|(chosen, _)| *chosen == statement) {
            assert!(
                plan.iter().any(|step| step.contains(index)),
                "{name}: {plan:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_record_keeps_an_account_that_was_deleted_meanwhile() {
    let site = Site::new("deleted");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .family::<QueueFamily>()
        .build()
        .expect("registry");
    let handlers = IntentRegistry::builder().handler(CreateAccountStore);
    let store = Store::open_with_intents(
        site.0.join("data"),
        test_master_keys(&site.0.join("credentials")).expect("KEK"),
        Arc::new(registry),
        Arc::new(handlers.build().expect("handlers")),
        Arc::new(ManualClock::new(AT)),
    )
    .await
    .expect("opened");
    let store = Arc::new(store);
    let domain = DomainName::parse("example.org").expect("a name");
    let server = HostSet::new(DomainName::parse("mail.example.com").expect("a name"));
    let directory = Directory::load(server.expect("short"), Vec::new(), &store)
        .await
        .expect("loaded");
    directory
        .create_domain(&store, system(), AT, domain.clone(), None)
        .await
        .expect("added");
    let address = |name| Address::new(name, domain.clone()).expect("an address");
    let mut accounts = Vec::new();
    for name in ["user01", "user02"] {
        let created = directory
            .create_account(&store, system(), AT, address(name), |_, _| Ok(()))
            .await
            .expect("created");
        accounts.push(created.id);
    }
    let targets = accounts
        .iter()
        .map(|&account| Target { account, tag: None });
    let id = accepted(&store, message(b"x", targets.collect()))
        .await
        .expect("accepted");

    directory
        .change_account(
            &store,
            system(),
            AT,
            address("user02"),
            AccountChange::Delete,
        )
        .await
        .expect("deleted");
    let kept = found(&store, id).await;
    assert_eq!(kept.targets[1].target.account, accounts[1]);
    let outcomes = [(accounts[0], Outcome::Delivered), (accounts[1], CLOSED)];
    let closed = set_outcomes(&store, system(), AT, id, outcomes).await;
    assert!(closed.expect("set"));
    directory.finish().await;
}

/// What the flow of a record asks for: the accounts without an outcome, a
/// part at a time, and what their copies are made of.
#[tokio::test]
async fn an_open_record_gives_what_waits_a_part_at_a_time() {
    let site = Site::new("waiting");
    let store = site.open().await;
    let tagged = Target {
        tag: Some("shop".into()),
        ..target(5)
    };
    let targets = vec![tagged.clone(), target(1), target(2), target(3), target(4)];
    let id = accepted(&store, message(b"x", targets))
        .await
        .expect("accepted");
    set(&store, id, 2, CLOSED).await.expect("set");
    let part = async |after: Option<u64>| {
        let found = waiting(&store, id, after.map(account), 2).await;
        let found = found.expect("read").expect("open");
        assert_eq!(found.accepted_at_unix_ms, AT);
        assert_eq!(found.envelope, envelope());
        found.targets
    };
    assert_eq!(part(None).await, [target(1), target(3)]);
    assert_eq!(part(Some(3)).await, [target(4), tagged]);
    assert_eq!(part(Some(5)).await, []);

    let other = for_two(&store, b"x").await;
    assert_eq!(count_open(&store).await.expect("read"), 2);
    for number in [1, 2] {
        set(&store, other, number, CLOSED).await.expect("set");
    }
    assert_eq!(count_open(&store).await.expect("read"), 1);
    let closed = waiting(&store, other, None, 2).await.expect("read");
    assert_eq!(closed, None);
    let retention = i64::try_from(INBOUND_RECORD_RETENTION.as_millis()).expect("small");
    prune(&store, AT + retention + 1).await.expect("pruned");
    let pruned = waiting(&store, other, None, 2).await.expect("read");
    assert_eq!(pruned, None);
}
