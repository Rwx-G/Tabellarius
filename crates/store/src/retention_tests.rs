//! Op log retention and its alerts (matrix rows No snapshot, Snapshot and
//! watermarks, Lagging consumer).

use std::sync::Arc;

use tabellarius_types::alert::{Alert, AlertKey, NoAlerts, RecordingAlerts};
use tabellarius_types::limits::RETENTION_ENTRIES_PER_TRANSACTION;

use crate::consumers::Consumer;
use crate::oplog_test_support::{
    Fixture, GLOBAL, GLOBAL_FEEDER, NOTE_COPIER, QUEUE, account_database, batch, every_family,
    note, oplog_registry, seq,
};
use crate::ops::{DatabaseKind, Seq};
use crate::retention::{AlertThresholds, Retained};
use crate::test_families::Beta;
use crate::{DatabaseName, Store, StoreError};

/// Thresholds no test log reaches.
const QUIET: AlertThresholds = AlertThresholds {
    growth: u64::MAX,
    lag: u64::MAX,
};

/// Logs `count` notes in `name`, one batch each.
fn log_notes(fixture: &Fixture, store: &Store, name: DatabaseName, count: usize) {
    for index in 0..count {
        let mut batch = batch();
        batch.push::<Beta>(note(name.kind(), &format!("note {index}")));
        fixture.submit(store, name, batch).expect("note logged");
    }
}

/// Advances, alone, the watermark `target` holds for `consumer` reading
/// `source` to `position`.
fn advance(
    fixture: &Fixture,
    store: &Store,
    consumer: &str,
    source: DatabaseName,
    target: DatabaseName,
    position: u64,
) {
    let mut batch = batch();
    batch.advance_watermark(consumer, source, seq(position));
    fixture.submit(store, target, batch).expect("advanced");
}

fn retain(
    fixture: &Fixture,
    store: &Store,
    name: DatabaseName,
    alerts: &RecordingAlerts,
    thresholds: AlertThresholds,
) -> Retained {
    fixture
        .run(store.retain_oplog_with(name, alerts, thresholds, RETENTION_ENTRIES_PER_TRANSACTION))
        .expect("retention pass")
}

#[test]
fn without_a_verified_snapshot_nothing_is_truncated_and_growth_alerts() {
    let fixture = Fixture::new("no-snapshot");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, GLOBAL, 5);
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, GLOBAL, 5);
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, QUEUE, 5);

    let alerts = RecordingAlerts::default();
    let retained = retain(
        &fixture,
        &store,
        GLOBAL,
        &alerts,
        AlertThresholds { growth: 4, ..QUIET },
    );
    assert_eq!(
        retained,
        Retained {
            floor: None,
            truncated: 0
        }
    );
    assert_eq!(fixture.positions(&store, GLOBAL), vec![1, 2, 3, 4, 5]);
    assert_eq!(
        alerts.raised(),
        vec![Alert::OpLogGrowthWithoutSnapshot {
            database: GLOBAL.to_string(),
            entries: 5,
            threshold: 4,
        }]
    );

    let quiet = RecordingAlerts::default();
    retain(
        &fixture,
        &store,
        GLOBAL,
        &quiet,
        AlertThresholds { growth: 5, ..QUIET },
    );
    assert_eq!(
        quiet.raised(),
        Vec::new(),
        "the threshold itself is not past"
    );
    let growth = AlertKey::op_log_growth(&GLOBAL.to_string());
    assert!(!alerts.cleared().contains(&growth));
    assert!(quiet.cleared().contains(&growth));
    fixture.close(store);
}

#[test]
fn retention_truncates_strictly_below_the_older_of_snapshot_and_watermarks() {
    let fixture = Fixture::new("floor");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, GLOBAL, 6);
    fixture
        .run(store.record_verified_snapshot(GLOBAL, seq(4)))
        .expect("snapshot recorded");
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, GLOBAL, 5);
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, QUEUE, 3);

    let retained = fixture
        .run(store.retain_oplog(GLOBAL, &NoAlerts))
        .expect("retention pass");
    assert_eq!(
        retained,
        Retained {
            floor: Some(seq(3)),
            truncated: 2
        }
    );
    assert_eq!(fixture.positions(&store, GLOBAL), vec![3, 4, 5, 6]);

    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, QUEUE, 6);
    let alerts = RecordingAlerts::default();
    let retained = retain(&fixture, &store, GLOBAL, &alerts, QUIET);
    assert_eq!(
        retained,
        Retained {
            floor: Some(seq(4)),
            truncated: 1
        }
    );
    assert_eq!(fixture.positions(&store, GLOBAL), vec![4, 5, 6]);
    assert_eq!(alerts.raised(), Vec::new());

    log_notes(&fixture, &store, GLOBAL, 1);
    assert_eq!(
        fixture.positions(&store, GLOBAL),
        vec![4, 5, 6, 7],
        "truncation never hands a position out again"
    );
    fixture.close(store);
}

#[test]
fn a_consumer_without_a_watermark_holds_the_whole_log() {
    let fixture = Fixture::new("missing-watermark");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, GLOBAL, 3);
    fixture
        .run(store.record_verified_snapshot(GLOBAL, seq(3)))
        .expect("snapshot recorded");
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, GLOBAL, 3);

    let alerts = RecordingAlerts::default();
    let retained = retain(
        &fixture,
        &store,
        GLOBAL,
        &alerts,
        AlertThresholds { lag: 2, ..QUIET },
    );
    assert_eq!(retained.floor, None);
    assert_eq!(fixture.positions(&store, GLOBAL), vec![1, 2, 3]);
    assert_eq!(
        alerts.raised(),
        vec![Alert::ConsumerLagging {
            consumer: GLOBAL_FEEDER.id.to_owned(),
            source: GLOBAL.to_string(),
            target: QUEUE.to_string(),
            entries_behind: 3,
            threshold: 2,
        }]
    );
    fixture.close(store);
}

#[test]
fn a_lagging_consumer_raises_an_alert_naming_the_target_that_lags() {
    let fixture = Fixture::new("lagging");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, GLOBAL, 6);
    fixture
        .run(store.record_verified_snapshot(GLOBAL, seq(6)))
        .expect("snapshot recorded");
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, GLOBAL, 6);
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, QUEUE, 1);

    let alerts = RecordingAlerts::default();
    let retained = retain(
        &fixture,
        &store,
        GLOBAL,
        &alerts,
        AlertThresholds { lag: 3, ..QUIET },
    );
    assert_eq!(retained.floor, Some(seq(1)));
    assert_eq!(
        alerts.raised(),
        vec![Alert::ConsumerLagging {
            consumer: GLOBAL_FEEDER.id.to_owned(),
            source: GLOBAL.to_string(),
            target: QUEUE.to_string(),
            entries_behind: 5,
            threshold: 3,
        }]
    );
    let lag = |target: DatabaseName| {
        AlertKey::consumer_lag(GLOBAL_FEEDER.id, &GLOBAL.to_string(), &target.to_string())
    };
    assert!(alerts.cleared().contains(&lag(GLOBAL)));
    assert!(!alerts.cleared().contains(&lag(QUEUE)));
    fixture.close(store);
}

#[test]
fn an_account_log_is_kept_for_the_server_databases_its_consumer_writes_to() {
    let fixture = Fixture::new("account-source");
    let store = fixture.open("store", &oplog_registry());
    fixture.create_account(&store);
    let account = account_database();
    log_notes(&fixture, &store, account, 4);
    fixture
        .run(store.record_verified_snapshot(account, seq(3)))
        .expect("snapshot recorded");
    advance(&fixture, &store, NOTE_COPIER.id, account, QUEUE, 2);
    advance(&fixture, &store, NOTE_COPIER.id, account, GLOBAL, 4);

    let retained = fixture
        .run(store.retain_oplog(account, &NoAlerts))
        .expect("retention pass");
    assert_eq!(retained.floor, Some(seq(2)));
    assert_eq!(fixture.positions(&store, account), vec![2, 3, 4]);
    fixture.close(store);
}

#[test]
fn without_consumers_the_snapshot_alone_is_the_floor() {
    let fixture = Fixture::new("snapshot-only");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, QUEUE, 4);
    let retained = fixture
        .run(store.retain_oplog(QUEUE, &NoAlerts))
        .expect("retention pass");
    assert_eq!(retained.floor, None);

    fixture
        .run(store.record_verified_snapshot(QUEUE, seq(3)))
        .expect("snapshot recorded");
    let retained = fixture
        .run(store.retain_oplog(QUEUE, &NoAlerts))
        .expect("retention pass");
    assert_eq!(
        retained,
        Retained {
            floor: Some(seq(3)),
            truncated: 2
        }
    );
    assert_eq!(fixture.positions(&store, QUEUE), vec![3, 4]);
    fixture.close(store);
}

#[test]
fn a_pass_larger_than_one_transaction_truncates_in_chunks() {
    let fixture = Fixture::new("chunks");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, QUEUE, 7);
    fixture
        .run(store.record_verified_snapshot(QUEUE, seq(7)))
        .expect("snapshot recorded");
    assert_eq!(fixture.truncation_floor(&store, QUEUE), None);

    let retained = fixture
        .run(store.retain_oplog_with(QUEUE, &NoAlerts, QUIET, 2))
        .expect("retention pass");
    assert_eq!(
        retained,
        Retained {
            floor: Some(seq(7)),
            truncated: 6
        }
    );
    assert_eq!(fixture.positions(&store, QUEUE), vec![7]);
    assert_eq!(fixture.truncation_floor(&store, QUEUE), Some(seq(7)));

    let again = fixture
        .run(store.retain_oplog_with(QUEUE, &NoAlerts, QUIET, 2))
        .expect("retention pass");
    assert_eq!(again.truncated, 0);
    assert_eq!(fixture.truncation_floor(&store, QUEUE), Some(seq(7)));
    fixture.close(store);
}

#[test]
fn growth_counts_the_entries_above_the_snapshot() {
    let fixture = Fixture::new("growth-above-snapshot");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, QUEUE, 6);
    fixture
        .run(store.record_verified_snapshot(QUEUE, seq(4)))
        .expect("snapshot recorded");

    let alerts = RecordingAlerts::default();
    retain(
        &fixture,
        &store,
        QUEUE,
        &alerts,
        AlertThresholds { growth: 1, ..QUIET },
    );
    assert_eq!(
        alerts.raised(),
        vec![Alert::OpLogGrowthWithoutSnapshot {
            database: QUEUE.to_string(),
            entries: 2,
            threshold: 1,
        }]
    );
    let quiet = RecordingAlerts::default();
    retain(
        &fixture,
        &store,
        QUEUE,
        &quiet,
        AlertThresholds { growth: 2, ..QUIET },
    );
    assert_eq!(quiet.raised(), Vec::new());
    fixture.close(store);
}

/// A consumer of `global.db` registered after its log was truncated.
const LATE_READER: Consumer = Consumer {
    id: "late-reader",
    source: DatabaseKind::Global,
    targets: &[DatabaseKind::Queue],
};

#[test]
fn a_consumer_behind_a_truncation_is_refused_instead_of_starting_part_way() {
    let fixture = Fixture::new("late-consumer");
    let store = fixture.open("store", &oplog_registry());
    log_notes(&fixture, &store, GLOBAL, 4);
    fixture
        .run(store.record_verified_snapshot(GLOBAL, seq(4)))
        .expect("snapshot recorded");
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, GLOBAL, 4);
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, QUEUE, 4);
    let retained = fixture
        .run(store.retain_oplog(GLOBAL, &NoAlerts))
        .expect("retention pass");
    assert_eq!(retained.truncated, 3);
    fixture.close(store);

    let later = Arc::new(
        every_family()
            .consumer(NOTE_COPIER)
            .consumer(GLOBAL_FEEDER)
            .consumer(LATE_READER)
            .build()
            .expect("registry"),
    );
    let store = fixture.open("store", &later);
    let late = fixture.run(store.consumer_entries(LATE_READER.id, GLOBAL, QUEUE, 10));
    assert!(
        matches!(
            &late,
            Err(StoreError::HistoryTruncated { watermark: None, floor, .. }) if *floor == seq(4)
        ),
        "{late:?}"
    );
    let mut first = batch();
    first.advance_watermark(LATE_READER.id, GLOBAL, seq(4));
    let advanced = fixture.submit(&store, QUEUE, first);
    assert!(
        matches!(
            &advanced,
            Err(StoreError::HistoryTruncated {
                watermark: None,
                ..
            })
        ),
        "{:?}",
        advanced.err()
    );
    assert_eq!(
        fixture
            .run(store.consumer_entries(GLOBAL_FEEDER.id, GLOBAL, QUEUE, 10))
            .ok(),
        Some(Vec::new()),
        "a consumer at or past the floor reads on"
    );
    log_notes(&fixture, &store, GLOBAL, 1);
    advance(&fixture, &store, GLOBAL_FEEDER.id, GLOBAL, QUEUE, 5);
    fixture.close(store);
}

#[test]
fn the_snapshot_position_only_moves_forward() {
    let fixture = Fixture::new("snapshot-forward");
    let store = fixture.open("store", &oplog_registry());
    let position = |store: &Store| -> Option<Seq> {
        fixture
            .run(store.snapshot_position(DatabaseName::Queue))
            .expect("read")
    };
    assert_eq!(position(&store), None);
    for (recorded, expected) in [(7, 7), (3, 7), (9, 9)] {
        fixture
            .run(store.record_verified_snapshot(QUEUE, seq(recorded)))
            .expect("snapshot recorded");
        assert_eq!(position(&store), Some(seq(expected)));
    }
    assert_eq!(
        fixture.run(store.snapshot_position(GLOBAL)).expect("read"),
        None,
        "each database records its own"
    );
    fixture.close(store);
}
