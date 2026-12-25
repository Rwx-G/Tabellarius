//! The bodies on the disk: one that is not what was accepted, the keys they
//! are sealed under, and what the logs say of them.

use std::io::Write;
use std::sync::{Mutex, PoisonError};

use tabellarius_store::OpFamily;
use tabellarius_types::peer::OriginalClient;
use tracing_subscriber::fmt::MakeWriter;

use super::*;
use crate::{EnvelopeError, Notify, QueueOp, prune, waiting};

#[tokio::test]
async fn a_body_that_is_not_the_one_accepted_is_an_error_naming_the_record() {
    let site = Site::new("damaged");
    let store = site.open().await;
    let long = [7_u8; 200_000];
    let other = for_two(&store, &long).await;
    type Damage = fn(&Path, &Path);
    let damages: [(&str, Damage); 5] = [
        ("altered", |body, _| {
            let mut bytes = std::fs::read(body).expect("read");
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            std::fs::write(body, bytes).expect("written");
        }),
        ("cut", |body, _| {
            let bytes = std::fs::read(body).expect("read");
            std::fs::write(body, &bytes[..bytes.len() / 2]).expect("written");
        }),
        ("emptied", |body, _| {
            std::fs::write(body, b"").expect("written");
        }),
        ("another record's", |body, other| {
            std::fs::copy(other, body).expect("copied");
        }),
        ("missing", |body, _| {
            std::fs::remove_file(body).expect("removed");
        }),
    ];
    for (name, damage) in damages {
        let id = for_two(&store, &long).await;
        damage(&site.body(id), &site.body(other));
        let error = body_of(&store, id).await.expect_err(name);
        assert!(
            matches!(error, QueueError::Body { record, .. } if record == id),
            "{name}: {error:?}"
        );
        assert!(error.to_string().contains(&id.to_string()), "{error}");
        assert!(
            matches!(found(&store, id).await.state, RecordState::Open(_)),
            "{name}: the record stays"
        );
        // It ends as any other.
        set(&store, id, 1, CLOSED).await.expect("set");
        assert!(set(&store, id, 2, CLOSED).await.expect("closed"));
        assert!(!site.body(id).exists());
    }
    assert_eq!(body_of(&store, other).await.expect("read"), long);
    let unknown = InboundId::of_body(tabellarius_types::id::QueueBlobId::from_bytes([1; 32]));
    assert!(matches!(
        body_of(&store, unknown).await,
        Err(QueueError::NoSuchRecord { record }) if record == unknown
    ));
}

#[tokio::test]
async fn a_row_that_cannot_be_read_is_an_error_naming_the_record() {
    let site = Site::new("rows");
    let store = site.open().await;
    let id = for_two(&store, b"x").await;
    let tamper = |sql: &str| store.tamper(QUEUE, sql.to_owned());
    tamper("UPDATE inbound_targets SET outcome = 99 WHERE account = 1")
        .await
        .expect("altered");
    assert!(matches!(
        record(&store, id).await,
        Err(QueueError::Outcome { record, .. }) if record == id
    ));
    type Expected = fn(&EnvelopeError) -> bool;
    let envelopes: [(&str, Expected); 3] = [
        ("x''", |error| matches!(error, EnvelopeError::Empty)),
        ("x'ff'", |error| {
            matches!(error, EnvelopeError::UnknownVersion(0xff))
        }),
        ("x'01ff'", |error| matches!(error, EnvelopeError::Codec(_))),
    ];
    for (envelope, expected) in envelopes {
        tamper(&format!("UPDATE inbound_records SET envelope = {envelope}"))
            .await
            .expect("altered");
        match record(&store, id).await {
            Err(QueueError::Envelope { record, source }) if record == id => {
                assert!(expected(&source), "{envelope}: {source:?}");
            }
            other => panic!("{envelope}: {other:?}"),
        }
    }
    tamper("UPDATE inbound_records SET id = 'none'")
        .await
        .expect("altered");
    assert!(matches!(
        open_records(&store, None).await,
        Err(QueueError::DamagedId)
    ));
}

/// The envelope of a row as the first build wrote it. This never changes: a
/// row in `queue.db` may be as old.
const ENVELOPE_V1: &str = include_str!("../../tests/fixtures/envelope.v1.hex");
/// The same with what the spam filter found, which never changes either.
const ENVELOPE_V2: &str = include_str!("../../tests/fixtures/envelope.v2.hex");

#[tokio::test]
async fn the_envelope_of_a_row_is_read_in_each_of_its_forms() {
    let site = Site::new("envelope");
    let store = site.open().await;
    let sample = QueueFamily::golden_samples().into_iter().find_map(|op| {
        let QueueOp::AcceptInbound(accept) = op else {
            return None;
        };
        Some((accept.envelope, accept.findings))
    });
    let (envelope, findings) = sample.expect("a sample of each");
    let sent = InboundMessage {
        envelope: envelope.clone(),
        findings: findings.clone(),
        ..message(b"x", vec![target(1)])
    };
    let id = accepted(&store, sent).await.expect("accepted");
    let row: String = store
        .read(QUEUE, |connection| {
            connection.query_row(
                "SELECT lower(hex(envelope)) FROM inbound_records",
                [],
                |row| row.get(0),
            )
        })
        .await
        .expect("read");
    assert_eq!(row, ENVELOPE_V2.trim());
    assert!(!format!("{findings:?}").contains(&format!("{:?}", findings.0)));
    let expect = async |findings: Findings| {
        let state = RecordState::Open(Box::new(envelope.clone()));
        assert_eq!(found(&store, id).await.state, state);
        let waiting = waiting(&store, id, None, 1).await.expect("read");
        let waiting = waiting.expect("open");
        assert_eq!(
            (waiting.envelope, waiting.findings),
            (envelope.clone(), findings)
        );
    };
    expect(findings).await;
    let older = ENVELOPE_V1.trim();
    let sql = format!("UPDATE inbound_records SET envelope = x'{older}'");
    store.tamper(QUEUE, sql).await.expect("altered");
    expect(Findings::default()).await;
}

/// Stops at the first bytes it gets until it is told to go on.
struct Halting {
    reached: Option<tokio::sync::oneshot::Sender<()>>,
    go_on: std::sync::mpsc::Receiver<()>,
}

impl Write for Halting {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Some(reached) = self.reached.take() {
            let _ = reached.send(());
            let _ = self.go_on.recv();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The end of the body is damaged, so reading it fails once the record is
/// closed, as it does when the file goes just before it is opened.
#[tokio::test]
async fn a_body_that_goes_while_it_is_read_is_not_told_as_damaged() {
    let site = Site::new("read-close");
    let store = site.open().await;
    for is_pruned in [false, true] {
        let id = for_two(&store, &[7; 200_000]).await;
        let mut bytes = std::fs::read(site.body(id)).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(site.body(id), bytes).expect("written");

        let (reached, halted) = tokio::sync::oneshot::channel();
        let (release, go_on) = std::sync::mpsc::channel();
        let output = Halting {
            reached: Some(reached),
            go_on,
        };
        let (read, ()) = tokio::join!(read_body(&store, id, output), async {
            halted.await.expect("reached");
            let outcomes = [(account(1), CLOSED), (account(2), CLOSED)];
            let closed = set_outcomes(&store, system(), AT, id, outcomes).await;
            assert!(closed.expect("set"));
            if is_pruned {
                prune(&store, i64::MAX).await.expect("pruned");
            }
            release.send(()).expect("waited for");
        });
        let error = read.map(|_| ()).expect_err("damaged");
        let expected = match error {
            QueueError::Closed { record } => !is_pruned && record == id,
            QueueError::NoSuchRecord { record } => is_pruned && record == id,
            _ => false,
        };
        assert!(expected, "pruned: {is_pruned}, {error:?}");
    }
}

#[tokio::test]
async fn an_open_record_keeps_the_key_of_its_body() {
    let site = Site::new("rotation");
    let store = site.open().await;
    let first = store.rotate_server_dek().await.expect("rotated");
    let old = for_two(&store, b"under the old key").await;
    let newest = store.rotate_server_dek().await.expect("rotated");
    assert_ne!(first, newest);
    let new = for_two(&store, b"under the new key").await;
    for (id, body) in [(old, "under the old key"), (new, "under the new key")] {
        assert_eq!(body_of(&store, id).await.expect("read"), body.as_bytes());
    }
    let refused = store.retire_server_dek(first).await;
    assert!(
        matches!(refused, Err(StoreError::ServerDekNotRetirable { .. })),
        "{refused:?}"
    );
    assert_eq!(
        body_of(&store, old).await.expect("read"),
        b"under the old key"
    );

    for number in [1, 2] {
        set(&store, old, number, Outcome::Delivered)
            .await
            .expect("set");
    }
    store
        .retire_server_dek(first)
        .await
        .expect("no body needs it");
    assert_eq!(
        body_of(&store, new).await.expect("read"),
        b"under the new key"
    );
}

/// What was logged, in memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut captured = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        captured.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// The body is a directory with a file in it, so its deletion fails.
#[tokio::test]
async fn a_body_that_cannot_be_deleted_is_logged_by_its_id_alone() {
    let site = Site::new("log");
    let store = site.open().await;
    let id = for_two(&store, b"x").await;
    std::fs::remove_file(site.body(id)).expect("removed");
    std::fs::create_dir_all(site.body(id).join("held")).expect("created");

    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.clone())
        .without_time()
        .finish();
    // With one subscriber alive, `tracing` disables for good a log line that a
    // thread without it, that of another test, comes to first.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let guard = tracing::subscriber::set_default(subscriber);
    set(&store, id, 1, CLOSED).await.expect("set");
    assert!(
        set(&store, id, 2, CLOSED).await.expect("closed"),
        "the outcome stands"
    );
    drop(guard);
    let log = captured.0.lock().unwrap_or_else(PoisonError::into_inner);
    let log = String::from_utf8(log.clone()).expect("text");
    assert!(log.contains(&id.to_string()), "{log}");
    assert!(!log.contains("example"), "{log}");
}

#[test]
fn no_debug_output_shows_what_a_peer_wrote() {
    let secret = "secret-value";
    let recipient = Recipient {
        address: secret.to_owned(),
        notify: Some(Notify {
            success: true,
            failure: false,
            delay: false,
        }),
        original: Some(crate::OriginalRecipient {
            kind: secret.to_owned(),
            address: secret.to_owned(),
        }),
    };
    let envelope = Envelope {
        hello: secret.to_owned(),
        client: OriginalClient {
            address: None,
            helo: Some(secret.to_owned()),
        },
        received_id: secret.to_owned(),
        received: vec![secret.to_owned()],
        sender: Some(secret.to_owned()),
        id: Some(secret.to_owned()),
        recipients: vec![recipient.clone()],
        ..envelope()
    };
    let target = Target {
        tag: Some(secret.into()),
        ..target(1)
    };
    let shown = format!(
        "{envelope:?} {recipient:?} {:?} {target:?} {:?}",
        recipient.original,
        InboundRecord {
            accepted_at_unix_ms: AT,
            state: RecordState::Open(Box::new(envelope.clone())),
            targets: vec![crate::RecordedTarget {
                target: target.clone(),
                outcome: None,
            }],
        }
    );
    assert!(!shown.contains(secret), "{shown}");
    assert!(!shown.contains("192.0.2.10"), "{shown}");
}
