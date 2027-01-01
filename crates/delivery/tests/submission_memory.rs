//! What the submissions being stored hold in memory, against what is reserved
//! for them: alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use memory::private_memory;
use tabellarius_delivery::{Delivery, Reception, SubmittedMail, WhenEnded};
use tabellarius_directory::Directory;
use tabellarius_queue::{
    Envelope, Notify, OriginalRecipient, Outbound, Recipient, SendingCounts, Source, TlsRequirement,
};
use tabellarius_store::DatabaseName;
use tabellarius_types::SystemClock;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AllocatedId, SendingIdentityId};
use tabellarius_types::limits::{
    ALIAS_TARGETS_MAX, INBOUND_ENVELOPE_ID_MAX_BYTES, INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES,
    INBOUND_RECEIVED_LINES_MAX, OUTBOUND_RECIPIENTS_MAX, SUBMISSION_RECORDINGS_BYTES,
    SUBMISSIONS_ACCEPTED_AT_ONCE, TRACE_LINE_MAX_BYTES,
};
use tabellarius_types::sending::SendingIdentityType;
use tokio::task::JoinSet;

#[path = "../../types/tests/support/memory.rs"]
mod memory;
#[expect(dead_code, reason = "the other tests use the rest")]
mod support;

static TEXT: [u8; 1024 * 1024] = [b'x'; 1024 * 1024];

/// The longest local part of RFC 5321 (section 4.5.3.1.1).
const LOCAL_PART_MAX_BYTES: usize = 64;

/// The accounts one message may lead to.
const ACCOUNTS: usize = OUTBOUND_RECIPIENTS_MAX * ALIAS_TARGETS_MAX;

/// The message that takes most: every value is as long as a client can make it,
/// and each recipient is an Alias of as many accounts as there may be, all of
/// them others, with a tag for each.
fn largest() -> SubmittedMail<impl Fn() -> Cursor<&'static [u8]> + Send + 'static> {
    let recipients = (0..OUTBOUND_RECIPIENTS_MAX).map(|number| {
        let alias = format!("alias{number}+");
        let tag = "t".repeat(LOCAL_PART_MAX_BYTES - alias.len());
        Recipient {
            address: format!("{alias}{tag}@example.org"),
            notify: Some(Notify {
                success: true,
                failure: true,
                delay: true,
            }),
            original: Some(OriginalRecipient {
                kind: "rfc822".to_owned(),
                address: "o".repeat(INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES - "rfc822".len()),
            }),
        }
    });
    SubmittedMail {
        source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
        kind: SendingIdentityType::Transactional,
        limits: support::widest_limits(),
        suppressed: Vec::new(),
        envelope: Envelope {
            received: vec!["l".repeat(TRACE_LINE_MAX_BYTES - 16); INBOUND_RECEIVED_LINES_MAX],
            sender: Some("s".repeat(64)),
            id: Some("e".repeat(INBOUND_ENVELOPE_ID_MAX_BYTES)),
            recipients: recipients.collect(),
            ..support::envelope(TEXT.len())
        },
        tls: TlsRequirement::Opportunistic,
        lifetime: Duration::from_secs(60),
        submitted_at_unix_ms: 0,
        text: || Cursor::new(&TEXT[..]),
        may_be_stored: Box::new(|| true),
        when_ended: WhenEnded::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_largest_submissions_hold_no_more_than_what_is_reserved() {
    const ROUNDS: usize = 8;
    let root = std::env::temp_dir().join(format!(
        "tabellarius-submission-memory-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let clock = Arc::new(SystemClock);
    let (store, directory) = support::start(&root, clock.clone()).await;
    support::add_account(&store, &directory, 0, "user01").await;
    // Before the directory is read, and not after: the allocator keeps what that
    // freed, and a submission that takes it would not be seen.
    let at_rest = private_memory();
    // Rows alone: to create so many accounts takes minutes, and none gets its
    // copy here.
    let rows = format!(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < {ACCOUNTS})
         INSERT INTO accounts (id, domain, local_part, suspended)
         SELECT 1000 + i, domains.id, 'account' || i, 0 FROM n, domains;
         WITH RECURSIVE n(i) AS
                (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < {OUTBOUND_RECIPIENTS_MAX})
         INSERT INTO aliases (id, domain, local_part)
         SELECT 1000 + i, domains.id, 'alias' || i FROM n, domains;
         INSERT INTO alias_targets (alias, account)
         SELECT 1000 + (id - 1000) / {ALIAS_TARGETS_MAX}, id FROM accounts WHERE id >= 1000"
    );
    store
        .tamper(DatabaseName::Global, rows)
        .await
        .expect("added");
    let server = HostSet::new(DomainName::parse("mail.example.com").expect("a name"));
    let directory = Directory::load(server.expect("short enough"), Vec::new(), &store);
    let directory = directory.await.expect("loaded");
    let delivery = Arc::new(Delivery::new(clock.clone()));
    let reception = Reception::new(clock.clone(), delivery, Arc::new(directory));
    let counts = SendingCounts::load(&store, clock.clone()).await;
    let counts = Arc::new(counts.expect("read"));
    let submissions = reception.submissions(Arc::new(Outbound::new(clock)), counts);
    let submissions = Arc::new(submissions);

    let mails: Vec<_> = (0..ROUNDS * SUBMISSIONS_ACCEPTED_AT_ONCE)
        .map(|_| largest())
        .collect();
    let is_over = Arc::new(AtomicBool::new(false));
    let sampler = {
        let is_over = Arc::clone(&is_over);
        std::thread::spawn(move || {
            let mut peak = 0;
            while !is_over.load(Ordering::Relaxed) {
                peak = peak.max(private_memory().saturating_sub(at_rest));
                std::thread::sleep(Duration::from_micros(200));
            }
            peak
        })
    };
    let mut submitted = JoinSet::new();
    for mail in mails {
        let (store, submissions) = (Arc::clone(&store), Arc::clone(&submissions));
        submitted.spawn(async move { submissions.submit(&store, mail).await });
    }
    while let Some(ended) = submitted.join_next().await {
        ended.expect("no panic").expect("queued");
    }
    is_over.store(true, Ordering::Relaxed);
    let peak = sampler.join().expect("no panic");
    let targets = store.read(DatabaseName::Queue, |connection| {
        connection.query_row("SELECT count(*) FROM inbound_targets", [], |row| row.get(0))
    });
    let targets: i64 = targets.await.expect("read");
    assert_eq!(
        targets,
        (ROUNDS * SUBMISSIONS_ACCEPTED_AT_ONCE * ACCOUNTS) as i64
    );
    println!("{peak} at most with the directory, {SUBMISSION_RECORDINGS_BYTES} reserved");
    assert!(peak <= SUBMISSION_RECORDINGS_BYTES, "{peak}");
    submissions.finish().await;
    reception.finish().await;
    let _ = std::fs::remove_dir_all(&root);
}
