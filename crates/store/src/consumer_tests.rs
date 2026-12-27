//! Durable consumers and their watermarks (matrix row Two targets, crash
//! between), with the test families.

use std::sync::Arc;

use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;

use crate::consumers::Consumer;
use crate::oplog_test_support::{
    AT_UNIX_MS, Fixture, GLOBAL, GLOBAL_FEEDER, NOTE_COPIER, QUEUE, account_database, batch,
    every_family, note, one, oplog_registry, raise, second_account, seq,
};
use crate::ops::{DatabaseKind, StorageEffect};
use crate::registry::RegistryError;
use crate::test_families::{Alpha, AlphaOp, Beta, BetaOp, RejectWidget};
use crate::{Batch, DatabaseName, Store, StoreError};

/// Runs [`NOTE_COPIER`] once into `target`: one batch copying every note
/// kept in the account past the watermark `target` holds, advancing that
/// watermark to the last entry read; `fail` adds an op that fails the
/// batch. Returns the entries read.
fn copy_notes(
    fixture: &Fixture,
    store: &Store,
    target: DatabaseName,
    fail: bool,
) -> Result<usize, StoreError> {
    let entries = fixture.run(store.consumer_entries(
        NOTE_COPIER.id,
        account_database(),
        target,
        usize::MAX,
    ))?;
    let Some(last) = entries.last() else {
        return Ok(0);
    };
    let mut batch = batch();
    for entry in &entries {
        if let Some(BetaOp::KeepNote(kept)) = entry.decode::<Beta>().transpose()? {
            batch.push::<Beta>(note(target.kind(), &kept.text));
        }
    }
    if fail {
        batch.push::<Alpha>(AlphaOp::RejectWidget(RejectWidget {
            reason: "forced failure between the two targets".to_owned(),
        }));
    }
    batch.advance_watermark(NOTE_COPIER.id, account_database(), last.seq);
    fixture.submit(store, target, batch)?;
    Ok(entries.len())
}

fn keep_notes(fixture: &Fixture, store: &Store, texts: &[&str]) {
    for text in texts {
        let mut batch = batch();
        batch.push::<Beta>(note(DatabaseKind::Account, text));
        fixture
            .submit(store, account_database(), batch)
            .expect("note kept");
    }
}

#[test]
fn malformed_consumers_are_refused_when_the_registry_is_built() {
    let malformed = [
        Consumer {
            id: "Not-Lowercase",
            ..NOTE_COPIER
        },
        Consumer {
            id: "trailing-",
            ..NOTE_COPIER
        },
        Consumer {
            id: "",
            ..NOTE_COPIER
        },
        Consumer {
            targets: &[],
            ..NOTE_COPIER
        },
        Consumer {
            targets: &[DatabaseKind::Queue, DatabaseKind::Queue],
            ..NOTE_COPIER
        },
        Consumer {
            targets: &[DatabaseKind::Account],
            ..GLOBAL_FEEDER
        },
    ];
    for consumer in malformed {
        let refused = every_family().consumer(consumer).build();
        assert!(
            matches!(refused, Err(RegistryError::Consumer { consumer: id, .. }) if id == consumer.id),
            "{consumer:?} was not refused"
        );
    }
    let twice = every_family()
        .consumer(NOTE_COPIER)
        .consumer(NOTE_COPIER)
        .build();
    assert!(matches!(
        twice,
        Err(RegistryError::Consumer { consumer, reason: "it is registered twice" }) if consumer == NOTE_COPIER.id
    ));
}

#[test]
fn a_watermark_advances_with_the_effects_of_its_batch_and_only_forward() {
    let fixture = Fixture::new("advance");
    let store = fixture.open("store", &oplog_registry());
    fixture.create_account(&store);
    keep_notes(&fixture, &store, &["first", "second"]);

    assert_eq!(copy_notes(&fixture, &store, QUEUE, false).ok(), Some(2));
    let positions = fixture.positions(&store, account_database());
    let last = seq(*positions.last().expect("two entries"));
    assert_eq!(
        fixture
            .run(store.watermark(NOTE_COPIER.id, account_database(), QUEUE))
            .ok(),
        Some(Some(last))
    );
    assert_eq!(fixture.count(&store, QUEUE, "beta_queue_notes"), 2);

    let mut again = batch();
    again.push::<Beta>(note(DatabaseKind::Queue, "first"));
    again.advance_watermark(NOTE_COPIER.id, account_database(), last);
    let refused = fixture.submit(&store, QUEUE, again);
    assert!(
        matches!(&refused, Err(StoreError::AlreadyConsumed { position, watermark, .. }) if *position == last && *watermark == last),
        "{:?}",
        refused.err()
    );
    assert_eq!(fixture.count(&store, QUEUE, "beta_queue_notes"), 2);
    assert_eq!(copy_notes(&fixture, &store, QUEUE, false).ok(), Some(0));

    let failed = copy_notes(&fixture, &store, GLOBAL, true);
    assert!(
        matches!(failed, Err(StoreError::OpFailed { .. })),
        "{failed:?}"
    );
    assert_eq!(
        fixture
            .run(store.watermark(NOTE_COPIER.id, account_database(), GLOBAL))
            .ok(),
        Some(None),
        "a failed batch leaves its watermark where it was"
    );
    assert_eq!(fixture.count(&store, GLOBAL, "beta_notes"), 0);
    fixture.close(store);
}

#[test]
fn a_consumer_failing_between_two_targets_runs_only_the_missing_half_after_restart() {
    let fixture = Fixture::new("two-targets");
    let registry = oplog_registry();
    let store = fixture.open("store", &registry);
    fixture.create_account(&store);
    keep_notes(&fixture, &store, &["one", "two", "three"]);

    assert_eq!(copy_notes(&fixture, &store, QUEUE, false).ok(), Some(3));
    assert!(copy_notes(&fixture, &store, GLOBAL, true).is_err());
    fixture.close(store);

    let store = fixture.open("store", &registry);
    assert_eq!(copy_notes(&fixture, &store, QUEUE, false).ok(), Some(0));
    assert_eq!(copy_notes(&fixture, &store, GLOBAL, false).ok(), Some(3));
    assert_eq!(fixture.count(&store, QUEUE, "beta_queue_notes"), 3);
    assert_eq!(fixture.count(&store, GLOBAL, "beta_notes"), 3);

    assert_eq!(copy_notes(&fixture, &store, QUEUE, false).ok(), Some(0));
    assert_eq!(copy_notes(&fixture, &store, GLOBAL, false).ok(), Some(0));
    assert_eq!(fixture.count(&store, QUEUE, "beta_queue_notes"), 3);
    assert_eq!(fixture.count(&store, GLOBAL, "beta_notes"), 3);
    fixture.close(store);
}

#[test]
fn watermark_advances_outside_a_registration_are_refused() {
    let fixture = Fixture::new("refused-advances");
    let store = fixture.open("store", &oplog_registry());
    fixture.create_account(&store);
    let position = seq(1);

    let mut unregistered = batch();
    unregistered.advance_watermark("nobody", GLOBAL, position);
    assert!(matches!(
        fixture.submit(&store, QUEUE, unregistered),
        Err(StoreError::ConsumerNotRegistered { consumer }) if consumer == "nobody"
    ));

    let mut wrong_target = batch();
    wrong_target.advance_watermark(NOTE_COPIER.id, account_database(), position);
    assert!(matches!(
        fixture.submit(&store, account_database(), wrong_target),
        Err(StoreError::NotAConsumerTarget { .. })
    ));
    let mut wrong_source = batch();
    wrong_source.advance_watermark(GLOBAL_FEEDER.id, QUEUE, position);
    assert!(
        matches!(
            store.storage_effect(QUEUE, &wrong_source),
            Err(StoreError::NotAConsumerTarget { .. })
        ),
        "the storage effect refuses what the writer refuses"
    );
    assert!(matches!(
        fixture.submit(&store, QUEUE, wrong_source),
        Err(StoreError::NotAConsumerTarget { .. })
    ));
    assert!(matches!(
        fixture.run(store.watermark(GLOBAL_FEEDER.id, GLOBAL, account_database())),
        Err(StoreError::NotAConsumerTarget { .. })
    ));

    let mut twice = batch();
    twice
        .advance_watermark(GLOBAL_FEEDER.id, GLOBAL, position)
        .advance_watermark(GLOBAL_FEEDER.id, GLOBAL, seq(2));
    assert!(matches!(
        fixture.submit(&store, QUEUE, twice),
        Err(StoreError::WatermarkAdvancedTwice { .. })
    ));
    assert!(matches!(
        fixture.submit(&store, QUEUE, batch()),
        Err(StoreError::EmptyBatch)
    ));
    assert_eq!(
        fixture
            .run(store.watermark(GLOBAL_FEEDER.id, GLOBAL, QUEUE))
            .ok(),
        Some(None)
    );

    let mut alone = batch();
    alone.advance_watermark(GLOBAL_FEEDER.id, GLOBAL, position);
    assert_eq!(
        store.storage_effect(QUEUE, &alone).ok(),
        Some(StorageEffect::DoesNotGrow)
    );
    let committed = fixture
        .submit(&store, QUEUE, alone)
        .expect("advanced alone");
    assert!(committed.is_empty());
    assert_eq!(fixture.positions(&store, QUEUE), Vec::<u64>::new());
    assert_eq!(
        fixture
            .run(store.watermark(GLOBAL_FEEDER.id, GLOBAL, QUEUE))
            .ok(),
        Some(Some(position))
    );
    fixture.close(store);
}

#[test]
fn an_advance_past_the_sources_last_position_and_a_read_of_nothing_are_refused() {
    let fixture = Fixture::new("past-the-log");
    let store = fixture.open("store", &oplog_registry());
    fixture.create_account(&store);
    keep_notes(&fixture, &store, &["only"]);
    let last = *fixture
        .positions(&store, account_database())
        .last()
        .expect("one entry");

    let mut ahead = batch();
    ahead.advance_watermark(NOTE_COPIER.id, account_database(), seq(last + 1));
    let refused = fixture.submit(&store, QUEUE, ahead);
    assert!(
        matches!(
            &refused,
            Err(StoreError::AdvancePastLog { position, last: reached, .. })
                if *position == seq(last + 1) && *reached == seq(last)
        ),
        "{:?}",
        refused.err()
    );
    assert_eq!(
        fixture
            .run(store.watermark(NOTE_COPIER.id, account_database(), QUEUE))
            .ok(),
        Some(None)
    );
    let mut at_the_end = batch();
    at_the_end.advance_watermark(NOTE_COPIER.id, account_database(), seq(last));
    fixture
        .submit(&store, QUEUE, at_the_end)
        .expect("the last position itself is reachable");

    let nothing = fixture.run(store.consumer_entries(NOTE_COPIER.id, account_database(), QUEUE, 0));
    assert!(
        matches!(&nothing, Err(StoreError::ZeroEntriesAsked { consumer }) if consumer == NOTE_COPIER.id),
        "{nothing:?}"
    );
    fixture.close(store);
}

/// A page ends with the entry that fills it, so there is always one to go on with.
#[test]
fn a_page_of_the_log_is_bounded_by_its_bytes_and_goes_on() {
    let fixture = Fixture::new("page");
    let store = fixture.open("store", &oplog_registry());
    fixture.create_account(&store);
    keep_notes(&fixture, &store, &["one", "two", "three", "four"]);
    let page = |entries, bytes| {
        let page = store.consumer_page(NOTE_COPIER.id, account_database(), QUEUE, entries, bytes);
        fixture.run(page).expect("read")
    };
    let all = page(usize::MAX, usize::MAX);
    let of = |count: usize| {
        all[..count]
            .iter()
            .map(|it| it.payload.len())
            .sum::<usize>()
    };
    assert_eq!(page(usize::MAX, 0), all[..1]);
    assert_eq!(page(usize::MAX, of(2)), all[..2]);
    assert_eq!(page(usize::MAX, of(2) + 1), all[..3]);
    assert_eq!(page(1, of(2)), all[..1]);
    fixture.close(store);
}

/// The first op past the watermark of which something is said ends the reading, however
/// many of other families, or that say nothing, come before it.
#[test]
fn the_first_unread_op_of_a_family_is_found_behind_the_others() {
    let fixture = Fixture::new("first-unread");
    let store = fixture.open("store", &oplog_registry());
    fixture.create_account(&store);
    let first = |text: &'static str| {
        let found = store.first_unread::<Beta, _>(
            NOTE_COPIER.id,
            account_database(),
            QUEUE,
            move |op, entry| match op {
                BetaOp::KeepNote(kept) if kept.text.starts_with(text) => {
                    Some((kept.text, entry.seq))
                }
                _ => None,
            },
        );
        fixture.run(found).expect("read").map(|(text, _)| text)
    };
    assert_eq!(first(""), None);
    keep_notes(&fixture, &store, &["one"]);
    keep_notes(&fixture, &store, &["two", "two again"]);
    assert_eq!(first("").as_deref(), Some("one"));
    assert_eq!(first("two").as_deref(), Some("two"));
    assert_eq!(first("three"), None);
    let of_another =
        store.first_unread::<Alpha, _>(NOTE_COPIER.id, account_database(), QUEUE, |_, entry| {
            Some(entry.seq)
        });
    assert_eq!(fixture.run(of_another).expect("read"), None);
    copy_notes(&fixture, &store, QUEUE, false).expect("copied");
    assert_eq!(first("two"), None);
    keep_notes(&fixture, &store, &["two at last"]);
    assert_eq!(first("two").as_deref(), Some("two at last"));
    fixture.close(store);
}

/// The reason [`GLOBAL_FEEDER`]'s batches carry, by which it knows the
/// entries it produced.
const FEEDER_REASON: &str = "global-feeder";

/// Runs [`GLOBAL_FEEDER`] once into `global.db` itself: copies every note
/// it did not produce past its watermark, skips the ones it did, and
/// advances to the last entry read. Returns the entries read.
fn feed_global(fixture: &Fixture, store: &Store) -> usize {
    let entries = fixture
        .run(store.consumer_entries(GLOBAL_FEEDER.id, GLOBAL, GLOBAL, usize::MAX))
        .expect("read");
    let Some(last) = entries.last() else {
        return 0;
    };
    let mut batch = Batch::new(
        Actor::new(Principal::System)
            .with_reason(FEEDER_REASON)
            .expect("a short reason"),
        Origin::System,
        AT_UNIX_MS,
    );
    for entry in &entries {
        if entry.actor.reason.as_deref() == Some(FEEDER_REASON) {
            continue;
        }
        if let Some(Ok(BetaOp::AddNote(added))) = entry.decode::<Beta>() {
            batch.push::<Beta>(note(
                DatabaseKind::Global,
                &format!("copy of {}", added.text),
            ));
        }
    }
    batch.advance_watermark(GLOBAL_FEEDER.id, GLOBAL, last.seq);
    fixture.submit(store, GLOBAL, batch).expect("fed");
    entries.len()
}

#[test]
fn a_consumer_writing_into_its_own_source_skips_the_entries_it_produced() {
    let fixture = Fixture::new("self-target");
    let store = fixture.open("store", &oplog_registry());
    for text in ["one", "two"] {
        fixture
            .submit(
                &store,
                GLOBAL,
                one::<Beta>(note(DatabaseKind::Global, text)),
            )
            .expect("note");
    }
    assert_eq!(feed_global(&fixture, &store), 2);
    assert_eq!(
        feed_global(&fixture, &store),
        2,
        "it reads back the copies it wrote"
    );
    assert_eq!(feed_global(&fixture, &store), 0, "and stops there");
    assert_eq!(fixture.count(&store, GLOBAL, "beta_notes"), 4);
    assert_eq!(fixture.positions(&store, GLOBAL), vec![1, 2, 3, 4]);
    fixture.close(store);
}

/// A consumer of account databases writing to the same account's database.
const ACCOUNT_INDEXER: Consumer = Consumer {
    id: "account-indexer",
    source: DatabaseKind::Account,
    targets: &[DatabaseKind::Account],
};

#[test]
fn an_account_to_account_consumer_stays_within_its_account() {
    let fixture = Fixture::new("account-to-account");
    let registry = Arc::new(
        every_family()
            .consumer(ACCOUNT_INDEXER)
            .build()
            .expect("registry"),
    );
    let original = fixture.open("original", &registry);
    fixture.create_account(&original);
    fixture.create_account_keys(&original, second_account());
    let first = account_database();
    let second = DatabaseName::Account(second_account());
    keep_notes(&fixture, &original, &["a", "b", "c"]);
    fixture
        .submit(
            &original,
            second,
            one::<Beta>(note(DatabaseKind::Account, "z")),
        )
        .expect("note");

    let mut across = batch();
    across.advance_watermark(ACCOUNT_INDEXER.id, first, seq(1));
    assert!(matches!(
        fixture.submit(&original, second, across),
        Err(StoreError::NotAConsumerTarget { .. })
    ));
    let mut within = batch();
    within.advance_watermark(ACCOUNT_INDEXER.id, first, seq(2));
    fixture
        .submit(&original, first, within)
        .expect("advanced within the account");

    let replayed = fixture.open("replayed", &registry);
    for name in [GLOBAL, first] {
        let recorded = fixture
            .run(original.recorded_oplog(name))
            .expect("recorded");
        fixture
            .run(replayed.replay(name, recorded))
            .expect("replayed");
    }
    assert_eq!(
        fixture
            .run(replayed.watermark(ACCOUNT_INDEXER.id, first, first))
            .ok(),
        Some(Some(seq(3))),
        "replay sets the account's own watermark to its end"
    );

    fixture
        .run(original.record_verified_snapshot(first, seq(3)))
        .expect("snapshot recorded");
    let retained = fixture
        .run(original.retain_oplog(first, &NoAlerts))
        .expect("retention pass");
    assert_eq!(
        retained.floor,
        Some(seq(2)),
        "retention reads the watermark the account itself holds"
    );
    assert_eq!(fixture.positions(&original, first), vec![2, 3]);
    fixture.close(original);
    fixture.close(replayed);
}

#[test]
fn a_watermark_inside_a_gap_resumes_at_the_next_entry() {
    let fixture = Fixture::new("gap-watermark");
    let store = fixture.open("store", &oplog_registry());
    fixture.create_account(&store);
    keep_notes(&fixture, &store, &["before"]);
    fixture
        .submit(
            &store,
            account_database(),
            raise(DatabaseKind::Account, 900),
        )
        .expect("raised");
    keep_notes(&fixture, &store, &["after"]);
    let positions = fixture.positions(&store, account_database());
    let after = *positions.last().expect("three entries");
    assert!(after > 900, "{positions:?}");

    let mut inside = batch();
    inside.advance_watermark(NOTE_COPIER.id, account_database(), seq(450));
    fixture.submit(&store, QUEUE, inside).expect("advanced");
    let entries = fixture
        .run(store.consumer_entries(NOTE_COPIER.id, account_database(), QUEUE, usize::MAX))
        .expect("read");
    let read: Vec<u64> = entries.iter().map(|entry| entry.seq.get()).collect();
    assert_eq!(read, vec![after]);
    fixture.close(store);
}
