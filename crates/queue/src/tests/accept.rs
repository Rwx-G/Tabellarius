//! What acceptance makes durable, refuses, and leaves when it fails.

use std::io::{Read, Write};
use std::net::Ipv6Addr;
use std::pin::pin;

use tabellarius_store::{OpFamily, StorageEffect, WalSync};
use tabellarius_types::actor::Origin;
use tabellarius_types::limits::{
    INBOUND_ADDRESS_MAX_BYTES, INBOUND_BODY_WRITES_MAX, INBOUND_ENVELOPE_ID_MAX_BYTES,
    INBOUND_HELLO_MAX_BYTES, INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES, INBOUND_RECEIVED_ID_MAX_BYTES,
    INBOUND_RECEIVED_LINES_MAX, INBOUND_RECIPIENTS_MAX, INBOUND_TARGETS_MAX,
    SMTP_MESSAGE_SIZE_MAX_BYTES, SPAM_FINDINGS_RECORD_MAX_BYTES, TRACE_LINE_MAX_BYTES,
};
use tabellarius_types::peer::OriginalClient;

use super::*;
use crate::{
    InvalidMessage, Notify, OriginalRecipient, QueueOp, RecordedTarget, Returned, outcome_op, prune,
};

/// Every field of an envelope at its limit.
fn largest_envelope() -> Envelope {
    let address = || "a".repeat(INBOUND_ADDRESS_MAX_BYTES);
    let recipient = Recipient {
        address: address(),
        notify: Some(Notify {
            success: true,
            failure: true,
            delay: true,
        }),
        original: Some(OriginalRecipient {
            kind: "rfc822".to_owned(),
            address: "b".repeat(INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES - "rfc822".len()),
        }),
    };
    Envelope {
        hello: "c".repeat(INBOUND_HELLO_MAX_BYTES),
        client: OriginalClient {
            address: Some(IpAddr::V6(Ipv6Addr::from_bits(u128::MAX))),
            helo: Some("g".repeat(INBOUND_HELLO_MAX_BYTES)),
        },
        received_id: "d".repeat(INBOUND_RECEIVED_ID_MAX_BYTES),
        received: vec!["f".repeat(TRACE_LINE_MAX_BYTES); INBOUND_RECEIVED_LINES_MAX],
        size: u64::MAX,
        sender: Some(address()),
        smtputf8: true,
        returned: Some(Returned::Full),
        id: Some("e".repeat(INBOUND_ENVELOPE_ID_MAX_BYTES)),
        recipients: vec![recipient; INBOUND_RECIPIENTS_MAX],
        ..envelope()
    }
}

#[tokio::test]
async fn a_message_for_two_accounts_is_whole_after_a_restart() {
    let site = Site::new("two");
    let store = site.open().await;
    let tagged = Target {
        tag: Some("shop".into()),
        ..target(1)
    };
    let sent = InboundMessage {
        envelope: Envelope {
            sender: None,
            ..envelope()
        },
        ..message(b"Subject: hello\r\n\r\n", vec![target(2), tagged.clone()])
    };
    let expected = sent.envelope.clone();
    let id = accepted(&store, sent).await.expect("accepted");
    store.close().await.expect("closed");

    let store = site.open().await;
    let waiting = |target| RecordedTarget {
        target,
        outcome: None,
    };
    assert_eq!(
        found(&store, id).await,
        InboundRecord {
            accepted_at_unix_ms: AT,
            state: RecordState::Open(Box::new(expected)),
            targets: vec![waiting(tagged), waiting(target(2))],
        },
        "in the order of the accounts"
    );
    assert_eq!(all_open(&store).await, [id]);
    assert_eq!(
        body_of(&store, id).await.expect("read"),
        b"Subject: hello\r\n\r\n"
    );
}

#[tokio::test]
async fn the_most_a_record_can_hold_is_accepted_and_closed() {
    let site = Site::new("most");
    let store = site.open().await;
    let numbers = 1..=INBOUND_TARGETS_MAX as u64;
    let tag = Some("t".repeat(INBOUND_ADDRESS_MAX_BYTES).into());
    let sent = InboundMessage {
        envelope: largest_envelope(),
        findings: Findings(vec![0xff; SPAM_FINDINGS_RECORD_MAX_BYTES]),
        ..message(
            b"x",
            numbers
                .clone()
                .map(|number| Target {
                    tag: tag.clone(),
                    ..target(number)
                })
                .collect(),
        )
    };
    let expected = sent.envelope.clone();
    let id = accepted(&store, sent).await.expect("accepted");
    let stored = found(&store, id).await;
    assert_eq!(stored.state, RecordState::Open(Box::new(expected)));
    assert_eq!(stored.targets.len(), INBOUND_TARGETS_MAX);
    assert!(stored.targets.iter().all(|target| target.target.tag == tag));

    let outcomes = numbers.map(|number| (account(number), Outcome::Delivered));
    let closed = set_outcomes(&store, system(), AT, id, outcomes).await;
    assert!(closed.expect("set"));
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn an_empty_body_is_kept_as_one() {
    let site = Site::new("empty");
    let store = site.open().await;
    let id = for_two(&store, b"").await;
    let (length, body) = read_body(&store, id, Vec::new()).await.expect("read");
    assert_eq!((length, body), (0, vec![]));
}

/// The most an Operator may let a message have, and room for the headers the
/// server puts above it.
const LARGEST_BODY: u64 = SMTP_MESSAGE_SIZE_MAX_BYTES as u64 + 4_096;

/// Zeros but for the number of each block, at its start: no two are the same.
struct Pattern {
    position: u64,
    length: u64,
}

impl Pattern {
    const BLOCK: usize = 4_096;

    fn new(length: u64) -> Self {
        Self {
            position: 0,
            length,
        }
    }
}

impl Read for Pattern {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = usize::try_from(self.length - self.position).unwrap_or(usize::MAX);
        let mut block = [0; Self::BLOCK];
        let number = self.position / Self::BLOCK as u64;
        block[..size_of::<u64>()].copy_from_slice(&number.to_le_bytes());
        let within = usize::try_from(self.position % Self::BLOCK as u64).expect("small");
        let count = left.min(buffer.len()).min(Self::BLOCK - within);
        buffer[..count].copy_from_slice(&block[within..within + count]);
        self.position += count as u64;
        Ok(count)
    }
}

/// Fails on the first byte that is not the one of the pattern.
struct SamePattern(Pattern);

impl Write for SamePattern {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut expected = vec![0; bytes.len()];
        self.0.read_exact(&mut expected)?;
        if expected == bytes {
            Ok(bytes.len())
        } else {
            Err(std::io::Error::other("other bytes"))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_body_of_the_largest_size_is_read_back() {
    let site = Site::new("largest");
    let store = site.open().await;
    let sent = InboundMessage {
        envelope: envelope(),
        findings: Findings::default(),
        targets: vec![target(1), target(2)],
        accepted_at_unix_ms: AT,
        body: || Pattern::new(LARGEST_BODY),
    };
    let id = accepted(&store, sent).await.expect("accepted");
    let same = SamePattern(Pattern::new(LARGEST_BODY));
    let (length, _) = read_body(&store, id, same).await.expect("the same bytes");
    assert_eq!(length, LARGEST_BODY);
}

#[tokio::test]
async fn a_message_a_record_cannot_hold_is_refused_before_anything_is_written() {
    let site = Site::new("invalid");
    let store = site.open().await;
    let two = || vec![target(1), target(2)];
    let targets = |count: usize| (1..=count as u64).map(target).collect::<Vec<_>>();
    let many = INBOUND_TARGETS_MAX + 1;
    for (targets, expected) in [
        (vec![], InvalidMessage::NoTarget),
        (
            vec![target(2), target(1), target(2)],
            InvalidMessage::TargetTwice {
                account: account(2),
            },
        ),
        (
            targets(many),
            InvalidMessage::TooManyTargets { count: many },
        ),
    ] {
        assert_refused(&store, envelope(), targets, &expected).await;
    }

    let count = INBOUND_RECIPIENTS_MAX + 1;
    let crowded = Envelope {
        recipients: vec![recipient("user01@example.org"); count],
        ..envelope()
    };
    let expected = InvalidMessage::TooManyRecipients { count };
    assert_refused(&store, crowded, two(), &expected).await;

    let count = INBOUND_RECEIVED_LINES_MAX + 1;
    let wordy = Envelope {
        received: vec!["by mail.example.com".to_owned(); count],
        ..envelope()
    };
    let expected = InvalidMessage::TooManyLines { count };
    assert_refused(&store, wordy, two(), &expected).await;

    type Lengthen = fn(&mut Envelope);
    let fields: [(Lengthen, usize); 8] = [
        (
            |envelope| envelope.received[1].push('x'),
            TRACE_LINE_MAX_BYTES,
        ),
        (|envelope| envelope.hello.push('x'), INBOUND_HELLO_MAX_BYTES),
        (
            |envelope| envelope.client.helo.as_mut().expect("one").push('x'),
            INBOUND_HELLO_MAX_BYTES,
        ),
        (
            |envelope| envelope.received_id.push('x'),
            INBOUND_RECEIVED_ID_MAX_BYTES,
        ),
        (
            |envelope| envelope.sender.as_mut().expect("one").push('x'),
            INBOUND_ADDRESS_MAX_BYTES,
        ),
        (
            |envelope| envelope.id.as_mut().expect("one").push('x'),
            INBOUND_ENVELOPE_ID_MAX_BYTES,
        ),
        (
            |envelope| envelope.recipients[1].address.push('x'),
            INBOUND_ADDRESS_MAX_BYTES,
        ),
        (
            |envelope| {
                let original = envelope.recipients[1].original.as_mut();
                original.expect("one").kind.push('x');
            },
            INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES,
        ),
    ];
    for (lengthen, limit) in fields {
        let mut envelope = largest_envelope();
        lengthen(&mut envelope);
        assert_too_long(&store, envelope, two(), limit).await;
    }
    let long_tag = Target {
        tag: Some("t".repeat(INBOUND_ADDRESS_MAX_BYTES + 1).into()),
        ..target(1)
    };
    assert_too_long(
        &store,
        envelope(),
        vec![long_tag],
        INBOUND_ADDRESS_MAX_BYTES,
    )
    .await;
    let long = Findings(vec![0; SPAM_FINDINGS_RECORD_MAX_BYTES + 1]);
    let refused = refusal_with(&store, envelope(), long, two()).await;
    let expected = InvalidMessage::TooLong {
        field: "findings",
        bytes: SPAM_FINDINGS_RECORD_MAX_BYTES + 1,
        limit: SPAM_FINDINGS_RECORD_MAX_BYTES,
    };
    assert_eq!(refused, expected);

    assert_eq!(count_rows(&store).await, [0, 0, 0]);
    assert_eq!(site.files(), Vec::<String>::new());
}

/// The rows of the records, of their targets and of the op log.
async fn count_rows(store: &Store) -> [i64; 3] {
    [
        count(store, "inbound_records").await,
        count(store, "inbound_targets").await,
        count(store, "oplog").await,
    ]
}

async fn refusal(store: &Store, envelope: Envelope, targets: Vec<Target>) -> InvalidMessage {
    refusal_with(store, envelope, Findings::default(), targets).await
}

async fn refusal_with(
    store: &Store,
    envelope: Envelope,
    findings: Findings,
    targets: Vec<Target>,
) -> InvalidMessage {
    let sent = InboundMessage {
        envelope,
        findings,
        targets,
        accepted_at_unix_ms: AT,
        body: || -> std::io::Empty { panic!("the body is not read") },
    };
    match accepted(store, sent).await {
        Err(QueueError::Invalid(refusal)) => refusal,
        other => panic!("{other:?}"),
    }
}

async fn assert_refused(
    store: &Store,
    envelope: Envelope,
    targets: Vec<Target>,
    expected: &InvalidMessage,
) {
    assert_eq!(refusal(store, envelope, targets).await, *expected);
}

async fn assert_too_long(store: &Store, envelope: Envelope, targets: Vec<Target>, most: usize) {
    let refused = refusal(store, envelope, targets).await;
    assert!(
        matches!(refused, InvalidMessage::TooLong { bytes, limit, .. }
            if limit == most && bytes == most + 1),
        "{refused:?}"
    );
}

/// Accepts a message while the key each of its first `retirements` bodies
/// was sealed under retires before the body is stored.
async fn accept_while_keys_retire(
    store: &Store,
    retirements: usize,
) -> Result<InboundId, QueueError> {
    let sealed = PausePoint::QueueBlobSealed;
    let mut generation = store.rotate_server_dek().await.expect("rotated");
    store.arm_pause(sealed).expect("open");
    let sent = message(b"sealed again", vec![target(1), target(2)]);
    let mut accepting = pin!(accepted(store, sent));
    let retiring = async {
        for retirement in 1..=retirements {
            wait_paused(store, sealed).await;
            let newest = store.rotate_server_dek().await.expect("rotated");
            let retired = store.retire_server_dek(generation).await;
            retired.expect("no stored body needs it");
            generation = newest;
            // Nothing is awaited in between, so the next write finds the
            // point armed.
            store.release_pause(sealed).expect("open");
            if retirement < retirements {
                store.arm_pause(sealed).expect("open");
            }
        }
    };
    tokio::select! {
        early = &mut accepting => panic!("a body was not written again: {early:?}"),
        () = retiring => {}
    }
    accepting.await
}

#[tokio::test]
async fn a_body_whose_key_retires_meanwhile_is_sealed_again() {
    let site = Site::new("retired");
    let store = site.open().await;
    for retirements in 1..INBOUND_BODY_WRITES_MAX {
        let id = accept_while_keys_retire(&store, retirements).await;
        let id = id.expect("accepted");
        assert_eq!(body_of(&store, id).await.expect("read"), b"sealed again");
        assert!(site.body(id).exists());
    }
    assert_eq!(
        site.files().len(),
        INBOUND_BODY_WRITES_MAX - 1,
        "one body for each record"
    );
}

#[tokio::test]
async fn a_body_whose_key_retires_each_time_is_given_up() {
    let site = Site::new("retired-always");
    let store = site.open().await;
    let error = accept_while_keys_retire(&store, INBOUND_BODY_WRITES_MAX)
        .await
        .expect_err("no write left");
    assert!(
        matches!(store_error(&error), StoreError::QueueBlobKeyRetired { .. }),
        "{error}"
    );
    assert_eq!(count(&store, "inbound_records").await, 0);
    assert_eq!(site.files(), Vec::<String>::new());
    for_two(&store, b"the next one").await;
}

#[tokio::test]
async fn the_caller_adds_to_the_batch_of_the_record() {
    let site = Site::new("open-batch");
    let store = site.open().await;
    let sent = message(b"x", vec![target(1), target(2)]);
    let (id, committed) = accept(&store, system(), sent, |record, mut batch| {
        batch.push::<QueueFamily>(outcome_op(record, account(2), CLOSED));
        store.submit(QUEUE, batch)
    })
    .await
    .expect("accepted");
    assert_eq!(committed.len(), 2);
    assert_eq!(found(&store, id).await.targets[1].outcome, Some(CLOSED));
}

#[tokio::test]
async fn a_commit_that_fails_leaves_no_body() {
    let site = Site::new("commit-fails");
    let store = site.open().await;
    let sent = message(b"x", vec![target(1), target(2)]);
    let refused = accept(&store, system(), sent, |record, mut batch| {
        batch.push::<QueueFamily>(outcome_op(record, account(9), CLOSED));
        store.submit(QUEUE, batch)
    })
    .await;
    assert!(
        matches!(refused, Err(QueueError::Refused(_))),
        "the caller's own op was refused"
    );
    assert_eq!(count_rows(&store).await, [0, 0, 0]);
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn a_commit_that_added_no_record_accepts_nothing() {
    let site = Site::new("not-committed");
    let store = site.open().await;
    let accept_in = async |flow| {
        let sent = message(b"x", vec![target(1), target(2)]);
        accept(&store, system(), sent, |_, batch| {
            start_flow(&store, flow, batch)
        })
        .await
    };
    let (id, start) = accept_in("flow-1").await.expect("accepted");
    assert!(matches!(start, IntentStart::Started(_)));
    assert_eq!(body_of(&store, id).await.expect("read"), b"x");
    // The intent exists already, so the store wrote nothing and says so.
    let refused = accept_in("flow-1").await;
    assert!(
        matches!(refused, Err(QueueError::NotCommitted { record }) if record != id),
        "{:?}",
        refused.map(|(record, _)| record)
    );
    assert_eq!(all_open(&store).await, [id]);
    assert_eq!(site.files(), [id.to_string()], "its body is gone");
    accept_in("flow-2").await.expect("a flow of its own");
}

/// The record is there and cannot be read back.
#[tokio::test]
async fn a_commit_that_succeeded_is_a_success_whatever_is_read_after_it() {
    let site = Site::new("unread");
    let store = site.open().await;
    let sent = message(b"x", vec![target(1), target(2)]);
    let accepted = accept(&store, system(), sent, async |_, batch| {
        store.submit(QUEUE, batch).await?;
        let away = "ALTER TABLE inbound_records RENAME TO away";
        store.tamper(QUEUE, away).await
    });
    let (record, ()) = accepted.await.expect("accepted");
    let failed = open_records(&store, None).await;
    assert!(matches!(failed, Err(QueueError::Store(_))), "{failed:?}");
    let back = "ALTER TABLE away RENAME TO inbound_records";
    store.tamper(QUEUE, back).await.expect("open");
    assert_eq!(all_open(&store).await, [record]);
    assert_eq!(body_of(&store, record).await.expect("read"), b"x");
}

#[tokio::test]
async fn an_error_after_the_commit_leaves_the_record_open_with_its_body() {
    let site = Site::new("late-error");
    let store = site.open().await;
    let sent = message(b"x", vec![target(1), target(2)]);
    let failed = accept(&store, system(), sent, |_, batch| async {
        store.submit(QUEUE, batch).await?;
        let nothing = Batch::new(system(), Origin::Delivery, AT);
        store.submit(QUEUE, nothing).await
    })
    .await
    .map(drop)
    .expect_err("the second commit was refused");
    assert!(store_error(&failed).nothing_persists(), "{failed}");
    let open = all_open(&store).await;
    assert_eq!(open.len(), 1);
    assert_eq!(body_of(&store, open[0]).await.expect("read"), b"x");
}

/// The commit fails at its last sync, so the WAL holds the whole of it, and a
/// server that stops there starts with the record. Until then nothing else is
/// accepted.
#[tokio::test]
async fn a_commit_that_may_come_back_keeps_its_body() {
    let site = Site::new("comes-back");
    let store = site.open().await;
    let before = for_two(&store, b"before").await;
    store.fail_wal_sync(QUEUE, WalSync::File).expect("open");
    let sent = message(b"x", vec![target(1), target(2)]);
    let failed = accepted(&store, sent).await.expect_err("the sync failed");
    assert!(!store_error(&failed).nothing_persists(), "{failed}");
    assert_eq!(all_open(&store).await, [before], "undone here");
    assert_eq!(site.files().len(), 2, "its body waits for the collection");
    let sent = message(b"y", vec![target(1), target(2)]);
    let refused = accepted(&store, sent).await.expect_err("no write");
    let refused = store_error(&refused);
    assert!(
        matches!(refused, StoreError::WriterStopped { .. }),
        "{refused}"
    );

    let stopped = Site::new("comes-back-stopped");
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .args([site.0.join("data"), site.0.join("credentials")])
        .arg(&stopped.0)
        .status()
        .expect("run");
    assert!(copied.success());
    let restarted = stopped.open().await;
    let open = all_open(&restarted).await;
    assert_eq!(open.len(), 2, "the commit is whole");
    assert_eq!(body_of(&restarted, open[1]).await.expect("read"), b"x");

    let after = for_two(&restarted, b"after").await;
    assert_eq!(collect(&restarted).await, 1, "the body of no record");
    assert_eq!(all_open(&restarted).await, [open[0], open[1], after]);
}

#[tokio::test]
async fn a_body_without_its_record_is_collected() {
    let site = Site::new("no-record");
    let store = site.open().await;
    // The process stops when the body is there and the record is not.
    let (reached, stopped) = tokio::sync::oneshot::channel();
    let sent = message(b"x", vec![target(1), target(2)]);
    tokio::select! {
        _ = accept(&store, system(), sent, |_, _| async {
            reached.send(()).expect("waited for");
            std::future::pending::<Result<(), StoreError>>().await
        }) => unreachable!("it never commits"),
        stopped = stopped => stopped.expect("reached"),
    }
    assert_eq!(site.files().len(), 1);
    store.close().await.expect("closed");

    let store = site.open().await;
    assert_eq!(count(&store, "inbound_records").await, 0);
    assert_eq!(collect(&store).await, 1);
    assert_eq!(site.files(), Vec::<String>::new());
}

/// What the reserve of free disk space (FR-64) goes by.
#[tokio::test]
async fn acceptance_grows_storage_and_nothing_after_it_does() {
    let site = Site::new("effects");
    let store = site.open().await;
    let effect = |batch: &Batch| store.storage_effect(QUEUE, batch).expect("known");
    let sent = message(b"x", vec![target(1)]);
    let (id, accepting) = accept(&store, system(), sent, |_, batch| {
        let grows = effect(&batch);
        let commit = store.submit(QUEUE, batch);
        async move { commit.await.map(|_| grows) }
    })
    .await
    .expect("accepted");
    assert_eq!(accepting, StorageEffect::Grows);
    let mut batch = Batch::new(system(), Origin::Delivery, AT);
    batch.push::<QueueFamily>(outcome_op(id, account(1), CLOSED));
    assert_eq!(effect(&batch), StorageEffect::DoesNotGrow);
    let prune = QueueFamily::golden_samples()
        .into_iter()
        .find(|op| matches!(op, QueueOp::PruneInbound(_)))
        .expect("a sample of each");
    let mut batch = Batch::new(system(), Origin::System, AT);
    batch.push::<QueueFamily>(prune);
    assert_eq!(effect(&batch), StorageEffect::DoesNotGrow);
}

/// The environment variable naming a size-capped file system, which
/// `scripts/check.sh` mounts.
const SMALL_FS: &str = "TABELLARIUS_SMALL_FS";
/// Set by `scripts/check.sh`, so that the test fails without [`SMALL_FS`]
/// rather than being skipped; `CI` has the same effect.
const REQUIRE_SMALL_FS: &str = "TABELLARIUS_REQUIRE_SMALL_FS";

/// The size-capped file system, if there is one.
pub(super) fn small_fs() -> Option<PathBuf> {
    let small_fs = std::env::var_os(SMALL_FS);
    if small_fs.is_none() {
        let required = [REQUIRE_SMALL_FS, "CI"].map(std::env::var_os);
        assert!(required == [None, None], "{SMALL_FS} is not set");
        eprintln!("skipped: {SMALL_FS} is not set; scripts/check.sh runs this test");
    }
    small_fs.map(PathBuf::from)
}

/// Fills the file system of `directory`, then frees `left` bytes of it.
pub(super) fn fill(directory: &Path, left: u64) {
    let mut file = std::fs::File::create(directory.join("filler")).expect("created");
    let block = vec![0_u8; 64 * 1024];
    let written = loop {
        match file.write(&block) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::StorageFull => {
                break file.metadata().expect("read").len();
            }
            Err(error) => panic!("{error}"),
        }
    };
    file.set_len(written.saturating_sub(left)).expect("freed");
}

#[tokio::test]
async fn a_full_disk_refuses_a_message_and_lets_the_others_end() {
    let Some(small_fs) = small_fs() else {
        return;
    };
    let site = Site::under(&small_fs, "full");
    let store = site.open().await;
    let before = for_two(&store, &[7; 100_000]).await;
    let rows = count_rows(&store).await;

    fill(&site.0, 512 * 1024);
    let sent = InboundMessage {
        envelope: envelope(),
        findings: Findings::default(),
        targets: vec![target(1), target(2)],
        accepted_at_unix_ms: AT,
        body: || Pattern::new(4 * 1024 * 1024),
    };
    let error = accepted(&store, sent).await.expect_err("no room");
    assert!(is_disk_full(&error), "{error:?}");
    assert_eq!(count_rows(&store).await, rows);
    assert_eq!(site.files(), [before.to_string()], "nothing is left of it");

    assert!(
        !set(&store, before, 1, Outcome::Delivered)
            .await
            .expect("set")
    );
    assert!(set(&store, before, 2, CLOSED).await.expect("closed"));
    assert_eq!(site.files(), Vec::<String>::new());
    prune(&store, i64::MAX).await.expect("pruned");
    assert_eq!(count(&store, "inbound_records").await, 0);
}
