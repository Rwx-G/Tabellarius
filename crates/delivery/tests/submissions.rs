//! What the submission of mail that leaves promises, one test or more for each
//! promise. The one about forced kills is in `submission_durability.rs`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::future::poll_fn;
use std::io::{self, Cursor, Read, Write};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tabellarius_delivery::{
    Delivery, FanOut, Reception, RecipientRefusal, Submissions, SubmitError, SubmittedMail,
    WhenEnded,
};
use tabellarius_directory::{AccountChange, Directory};
use tabellarius_queue::{
    DeliveryStatus, Envelope, NoPlaces, Outbound, OutboundId, Recipient, SendingCounts,
    SendingPeriod, Source, SuppressedBy, SuppressedRecipient, SuppressionCause, TlsRequirement,
    delivery_record,
};
use tabellarius_store::{DatabaseName, PausePoint, Store, WalSync};
use tabellarius_types::ManualClock;
use tabellarius_types::address::Address;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{
    INBOUND_OPEN_RECORDS_MAX, MESSAGE_SIZE_MAX_DEFAULT_BYTES, SUBMISSIONS_ACCEPTED_AT_ONCE,
    SUPPRESSED_RECORDS_WAITING_MAX,
};
use tabellarius_types::sending::{SendingIdentityType, SendingLimits};
use tokio::task::JoinSet;
use tokio::time::timeout;

mod support;

use support::{add_account, check_mail, domain, envelope, start, system, widest_limits};

const AT: i64 = 1_796_515_200_000;
/// How long a test waits for what must come. It is no measure of speed.
const WAIT: Duration = Duration::from_secs(120);
const INTERVAL: Duration = Duration::from_millis(10);
const TEXT: &[u8] = b"Subject: Hello\r\n\r\nAt noon\r\n";

/// A server with the accounts `user01` to `user03`, all in the Alias `team`.
struct Site {
    root: PathBuf,
    clock: Arc<ManualClock>,
    store: Arc<Store>,
    directory: Arc<Directory>,
    reception: Reception,
    submissions: Submissions,
    outbound: Arc<Outbound>,
    counts: Arc<SendingCounts>,
    accounts: Vec<AccountId>,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new(label: &str) -> Self {
        let name = format!("tabellarius-submissions-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        // Before anything is logged.
        captured();
        let clock = Arc::new(ManualClock::new(AT));
        let (store, directory) = start(&root, clock.clone()).await;
        let mut accounts = Vec::new();
        let mut addresses = Vec::new();
        for local_part in ["user01", "user02", "user03"] {
            accounts.push(add_account(&store, &directory, AT, local_part).await);
            addresses.push(address(local_part));
        }
        let team = directory.create_alias(&store, system(), AT, address("team"), addresses);
        team.await.expect("created");
        let directory = Arc::new(directory);
        let delivery = Arc::new(Delivery::new(clock.clone()));
        let reception = Reception::new(clock.clone(), delivery, Arc::clone(&directory));
        let outbound = Arc::new(Outbound::new(clock.clone()));
        let counts = SendingCounts::load(&store, clock.clone()).await;
        let counts = Arc::new(counts.expect("read"));
        Self {
            root,
            clock,
            store,
            directory,
            submissions: reception.submissions(Arc::clone(&outbound), Arc::clone(&counts)),
            counts,
            reception,
            outbound,
            accounts,
        }
    }

    async fn submit(&self, to: &[&str]) -> Result<OutboundId, SubmitError> {
        self.submissions.submit(&self.store, mail(to)).await
    }

    /// Makes the local copies until none is left to make.
    async fn run_to_the_end(&self) {
        let done = async {
            loop {
                let page = self.store.owned_flows::<FanOut>(None).await;
                if page.expect("read").flows.is_empty() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = self.reception.run(&self.store, &NoAlerts, INTERVAL) => unreachable!("it never ends"),
            ended = timeout(WAIT, done) => ended.expect("every flow ends"),
        }
    }

    /// How many messages each account has.
    async fn copies(&self) -> Vec<usize> {
        let mut copies = Vec::new();
        for &account in &self.accounts {
            copies.push(check_mail(&self.store, account).await);
        }
        copies
    }

    async fn count(&self, table: &str) -> i64 {
        let sql = format!("SELECT count(*) FROM {table}");
        let counted = self.store.read(DatabaseName::Queue, move |connection| {
            connection.query_row(&sql, [], |row| row.get(0))
        });
        counted.await.expect("read")
    }

    /// Checks that no row or body of a message is there.
    async fn assert_nothing_stored(&self) {
        for table in ["outbound_messages", "delivery_records", "inbound_records"] {
            assert_eq!(self.count(table).await, 0, "{table}");
        }
        let bodies = std::fs::read_dir(self.root.join("data/queue/blobs"));
        assert_eq!(bodies.map_or(0, Iterator::count), 0);
    }

    async fn status(&self, number: u64) -> DeliveryStatus {
        let id = NonZeroU64::new(number).expect("not zero");
        let record = delivery_record(&self.store, DeliveryId::from_allocated(id)).await;
        record.expect("read").expect("it is there").status
    }

    async fn change(&self, local_part: &str, change: AccountChange) {
        let changed =
            self.directory
                .change_account(&self.store, system(), AT, address(local_part), change);
        changed.await.expect("changed");
    }
}

fn address(local_part: &str) -> Address {
    Address::new(local_part, domain()).expect("an address")
}

fn with_text<S>(to: &[&str], size: usize, text: S) -> SubmittedMail<S> {
    let recipients = to.iter().map(|&address| Recipient {
        address: address.to_owned(),
        notify: None,
        original: None,
    });
    SubmittedMail {
        source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
        kind: SendingIdentityType::Transactional,
        limits: widest_limits(),
        suppressed: Vec::new(),
        envelope: Envelope {
            sender: Some("shop@example.org".to_owned()),
            recipients: recipients.collect(),
            ..envelope(size)
        },
        tls: TlsRequirement::Opportunistic,
        lifetime: Duration::from_secs(5 * 24 * 60 * 60),
        submitted_at_unix_ms: AT,
        text,
        may_be_stored: Box::new(|| true),
        when_ended: WhenEnded::default(),
    }
}

fn mail(to: &[&str]) -> SubmittedMail<impl Fn() -> Cursor<&'static [u8]> + Send + use<>> {
    with_text(to, TEXT.len(), || Cursor::new(TEXT))
}

/// What was logged, in memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut captured = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        captured.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The log of the whole process, that of all the tests, captured before the
/// first line.
fn captured() -> &'static Captured {
    static CAPTURED: OnceLock<Captured> = OnceLock::new();
    CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .without_time()
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("the only one");
        captured
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn mail_for_two_other_servers_is_one_message_that_is_due_at_once() {
    let site = Site::new("external").await;
    site.submit(&["a@example.net", "b@example.com"])
        .await
        .expect("queued");
    timeout(WAIT, site.outbound.wait_queued())
        .await
        .expect("the worker is told");
    let waiting = site.outbound.count(&site.store, AT).await.expect("read");
    assert_eq!((waiting.waiting, waiting.due), (2, 2));
    assert_eq!(site.count("outbound_messages").await, 1);
    assert_eq!(site.count("delivery_records").await, 2);
    assert_eq!(site.count("inbound_records").await, 0);
    assert_eq!(site.reception.open_records(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn local_recipients_get_one_copy_an_account_and_nothing_leaves() {
    let site = Site::new("local").await;
    site.submit(&["user01@example.org"]).await.expect("queued");
    // One of them has it by two of its addresses.
    let to = ["team@example.org", "user02+shop@example.org"];
    site.submit(&to).await.expect("queued");
    assert_eq!(site.count("outbound_recipients").await, 0);
    assert_eq!(site.reception.open_records(), 2);
    site.run_to_the_end().await;
    assert_eq!(site.copies().await, [2, 1, 1]);
    for number in 1..=3 {
        assert_eq!(site.status(number).await, DeliveryStatus::Delivered);
    }
    assert_eq!(
        site.count("outbound_messages WHERE closed_at IS NULL")
            .await,
        0
    );
    assert_eq!(site.reception.open_records(), 0);
}

/// The submitter is known to the server, so no layer that judges strangers
/// has a say, and the copy is as any other one.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_for_both_has_its_local_copy_while_the_other_recipient_waits() {
    let site = Site::new("both").await;
    site.submit(&["a@example.net", "user01@example.org"])
        .await
        .expect("queued");
    site.run_to_the_end().await;
    assert_eq!(site.copies().await, [1, 0, 0]);
    assert_eq!(site.status(1).await, DeliveryStatus::Queued);
    assert_eq!(site.status(2).await, DeliveryStatus::Delivered);
    assert_eq!(
        site.count("outbound_messages WHERE closed_at IS NULL")
            .await,
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hosted_domain_never_leaves_however_it_is_written_and_an_address_counts_once() {
    let site = Site::new("written").await;
    let to = [
        "user01@EXAMPLE.org",
        "USER01@example.org",
        "user01@example.org.",
        "a@Example.net",
        "a@example.net",
    ];
    site.submit(&to).await.expect("queued");
    assert_eq!(site.count("delivery_records").await, 2);
    assert_eq!(site.count("outbound_recipients").await, 1);
    site.run_to_the_end().await;
    assert_eq!(site.copies().await, [1, 0, 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recipient_that_cannot_be_taken_refuses_the_message_and_is_named_by_its_place() {
    let site = Site::new("refused").await;
    site.change("user03", AccountChange::Delete).await;
    let without_accounts = DomainName::parse("example.com").expect("a domain");
    let created = site
        .directory
        .create_domain(&site.store, system(), AT, without_accounts, None);
    created.await.expect("added");
    for (address, expected, is_temporary) in [
        ("nobody@example.org", RecipientRefusal::Unknown, false),
        ("user03@example.org", RecipientRefusal::Closed, false),
        (
            "postmaster@example.com",
            RecipientRefusal::NoPostmaster,
            true,
        ),
        ("a@[192.0.2.1]", RecipientRefusal::Unroutable, false),
        ("no address", RecipientRefusal::Unroutable, false),
    ] {
        let refused = site
            .submit(&["a@example.net", "user01@example.org", address])
            .await;
        let error = refused.expect_err(address);
        assert!(
            matches!(error, SubmitError::Recipient { place: 2, reason } if reason == expected),
            "{address}: {error:?}"
        );
        assert_eq!(error.is_temporary(), is_temporary, "{address}");
        assert!(!error.may_be_stored());
        assert!(!error.to_string().contains(address));
    }
    let nobody = site.submit(&[]).await.expect_err("for nobody");
    assert!(matches!(nobody, SubmitError::Invalid(_)), "{nobody:?}");
    site.assert_nothing_stored().await;
}

/// The team has those that are left.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_account_of_an_alias_keeps_it_from_nobody() {
    let site = Site::new("closed").await;
    site.change("user03", AccountChange::Delete).await;
    site.submit(&["team@example.org"]).await.expect("queued");
    site.run_to_the_end().await;
    assert_eq!(site.status(1).await, DeliveryStatus::Delivered);
    assert_eq!(site.copies().await[..2], [1, 1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_room_for_local_mail_leaves_the_mail_for_others_alone() {
    let site = Site::new("full").await;
    let sql = format!(
        "INSERT INTO inbound_records (id, accepted_at, body, envelope)
         WITH RECURSIVE counter(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM counter)
         SELECT 'record ' || n, 0, 'body ' || n, x'' FROM counter LIMIT {INBOUND_OPEN_RECORDS_MAX}"
    );
    site.store
        .tamper(DatabaseName::Queue, sql)
        .await
        .expect("open");
    let counted = async {
        while site.reception.open_records() < INBOUND_OPEN_RECORDS_MAX {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        () = site.reception.run(&site.store, &NoAlerts, INTERVAL) => unreachable!("it never ends"),
        counted = timeout(WAIT, counted) => counted.expect("a pass counts them"),
    }
    let refused = site.submit(&["a@example.net", "user01@example.org"]).await;
    let refused = refused.expect_err("no room");
    assert!(
        matches!(refused, SubmitError::TooManyOpenRecords),
        "{refused:?}"
    );
    assert!(refused.is_temporary() && !refused.may_be_stored());
    assert_eq!(site.count("outbound_messages").await, 0);
    site.submit(&["a@example.net"]).await.expect("queued");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_submission_is_told_apart_when_nothing_or_perhaps_something_is_stored() {
    let site = Site::new("commit").await;
    let to = ["a@example.net", "user01@example.org"];
    let given_up = SubmittedMail {
        may_be_stored: Box::new(|| false),
        ..mail(&to)
    };
    let given_up = site.submissions.submit(&site.store, given_up).await;
    let given_up = given_up.expect_err("given up");
    assert!(matches!(given_up, SubmitError::GivenUp), "{given_up:?}");
    assert!(!given_up.may_be_stored());

    // It is shorter than it was said to be.
    let cut = with_text(&to, TEXT.len() + 1, || Cursor::new(TEXT));
    let cut = site
        .submissions
        .submit(&site.store, cut)
        .await
        .expect_err("cut");
    assert!(matches!(cut, SubmitError::NotStored(_)), "{cut:?}");
    assert!(cut.is_temporary() && !cut.may_be_stored());

    // The commit itself is refused: an earlier message has the rows of this one.
    let taken = "INSERT INTO inbound_records (position, id, accepted_at, closed_at)
         VALUES (1000, 'taken', 0, 0);
         CREATE TRIGGER refuse BEFORE INSERT ON outbound_messages
         BEGIN SELECT raise(ABORT, 'refused'); END";
    site.store
        .tamper(DatabaseName::Queue, taken)
        .await
        .expect("open");
    let refused = site.submit(&to).await.expect_err("refused");
    assert!(matches!(refused, SubmitError::NotStored(_)), "{refused:?}");
    let undone = "DELETE FROM inbound_records; DROP TRIGGER refuse";
    site.store
        .tamper(DatabaseName::Queue, undone)
        .await
        .expect("open");
    site.assert_nothing_stored().await;
    assert_eq!(site.reception.open_records(), 0);

    site.store
        .fail_wal_sync(DatabaseName::Queue, WalSync::File)
        .expect("open");
    let unknown = site.submit(&to).await.expect_err("unknown");
    assert!(
        matches!(unknown, SubmitError::Unknown(Some(_))),
        "{unknown:?}"
    );
    assert!(unknown.is_temporary() && unknown.may_be_stored());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_submission_goes_on_without_its_caller() {
    let site = Site::new("leaves").await;
    site.store
        .arm_pause(PausePoint::QueueBlobSealed)
        .expect("open");
    {
        let to = ["a@example.net", "user01@example.org"];
        let mut submitting = pin!(site.submit(&to));
        let paused = async {
            let point = PausePoint::QueueBlobSealed;
            while !site.store.wait_paused(point, Duration::ZERO).expect("open") {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            submitted = &mut submitting => panic!("{submitted:?}"),
            () = paused => {}
        }
    }
    assert_eq!(site.count("outbound_messages").await, 0);
    // The drain waits for it.
    let mut finished = pin!(site.submissions.finish());
    poll_fn(|context| {
        assert!(finished.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    site.store
        .release_pause(PausePoint::QueueBlobSealed)
        .expect("open");
    finished.await;
    assert_eq!(site.count("outbound_messages").await, 1);
    site.run_to_the_end().await;
    assert_eq!(site.copies().await, [1, 0, 0]);
}

/// A gate the readers of messages stop at.
#[derive(Default)]
struct Gate {
    is_open: Mutex<bool>,
    opened: Condvar,
    came: AtomicUsize,
}

struct Gated {
    gate: Arc<Gate>,
    text: Cursor<&'static [u8]>,
}

impl Read for Gated {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.text.position() == 0 {
            self.gate.came.fetch_add(1, Ordering::Relaxed);
            let is_open = self.gate.is_open.lock().expect("no panic");
            let waited = self
                .gate
                .opened
                .wait_timeout_while(is_open, WAIT, |is_open| !*is_open);
            assert!(!waited.expect("no panic").1.timed_out(), "the gate opens");
        }
        self.text.read(buffer)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn so_many_submissions_are_stored_at_once_and_the_others_wait() {
    let site = Arc::new(Site::new("turns").await);
    let gate = Arc::new(Gate::default());
    let submit = |size: usize| {
        let (site, gate) = (Arc::clone(&site), Arc::clone(&gate));
        async move {
            let text = move || Gated {
                gate: Arc::clone(&gate),
                text: Cursor::new(TEXT),
            };
            let mail = with_text(&["a@example.net"], size, text);
            site.submissions.submit(&site.store, mail).await
        }
    };
    let mut submitting = JoinSet::new();
    // All but one of the large ones wait, and leave room to a small one.
    let large = MESSAGE_SIZE_MAX_DEFAULT_BYTES;
    for _ in 0..=SUBMISSIONS_ACCEPTED_AT_ONCE {
        submitting.spawn(submit(large));
    }
    for _ in 0..=SUBMISSIONS_ACCEPTED_AT_ONCE {
        submitting.spawn(submit(TEXT.len()));
    }
    let came = || gate.came.load(Ordering::Relaxed);
    let full = async {
        while came() < SUBMISSIONS_ACCEPTED_AT_ONCE {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(WAIT, full).await.expect("they have their turns");
    // Each of these takes the pool of the store, which one more reader would
    // have had by then.
    for _ in 0..8 {
        site.count("outbound_messages").await;
    }
    assert_eq!(came(), SUBMISSIONS_ACCEPTED_AT_ONCE);
    *gate.is_open.lock().expect("no panic") = true;
    gate.opened.notify_all();
    let mut queued = 0;
    while let Some(ended) = submitting.join_next().await {
        // The large ones are shorter than they were said to be.
        queued += i64::from(ended.expect("no panic").is_ok());
    }
    assert_eq!(queued, SUBMISSIONS_ACCEPTED_AT_ONCE as i64 + 1);
    assert_eq!(site.count("outbound_messages").await, queued);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_submission_is_logged_by_its_ids_and_counts_alone() {
    let site = Site::new("log").await;
    let to = ["secret1@example.net", "user01@example.org"];
    let id = site.submit(&to).await.expect("queued");
    site.submit(&["secret2@example.org"])
        .await
        .expect_err("unknown");
    let log = captured()
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let log = String::from_utf8(log).expect("text");
    let line = format!(
        "submission queued id=\"{}\" identity={} outbound={id} local=1 external=1",
        envelope(0).received_id,
        SendingIdentityId::from_allocated(NonZeroU64::MIN)
    );
    assert!(log.lines().any(|logged| logged.ends_with(&line)), "{log}");
    assert!(!log.contains("secret") && !log.contains("example"), "{log}");
}

/// What was told of the end of each submission, in order.
#[derive(Clone, Default)]
struct Told(Arc<Mutex<Vec<String>>>);

impl Told {
    /// The same mail, whose end is told here by the name of its outcome.
    fn of<S>(&self, mail: SubmittedMail<S>) -> SubmittedMail<S> {
        let told = Arc::clone(&self.0);
        let tell = move |outcome: &Result<OutboundId, SubmitError>| {
            let name = match outcome {
                Ok(_) => "queued",
                Err(SubmitError::Recipient { .. }) => "recipient",
                Err(SubmitError::GivenUp) => "given up",
                Err(SubmitError::NotStored(_)) => "not stored",
                Err(SubmitError::Unknown(_)) => "unknown",
                Err(error) => panic!("{error}"),
            };
            told.lock().expect("no panic").push(name.to_owned());
        };
        SubmittedMail {
            when_ended: WhenEnded::new(tell),
            ..mail
        }
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().expect("no panic"))
    }
}

/// Polls `future` once and drops it, like a caller that goes away.
async fn leave<T>(future: impl Future<Output = T>) {
    let mut future = pin!(future);
    poll_fn(|context| {
        let _ = future.as_mut().poll(context);
        Poll::Ready(())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_a_submission_is_told_once_though_its_caller_left() {
    let site = Site::new("told").await;
    let told = Told::default();
    let to = ["a@example.net", "user01@example.org"];

    leave(site.submissions.submit(&site.store, told.of(mail(&to)))).await;
    site.submissions.finish().await;
    assert_eq!(told.take(), ["queued"]);

    let unknown = mail(&["nobody@example.org"]);
    leave(site.submissions.submit(&site.store, told.of(unknown))).await;
    assert_eq!(told.take(), ["recipient"]);

    let given_up = SubmittedMail {
        may_be_stored: Box::new(|| false),
        ..mail(&to)
    };
    leave(site.submissions.submit(&site.store, told.of(given_up))).await;
    site.submissions.finish().await;
    assert_eq!(told.take(), ["given up"]);

    let cut = with_text(&to, TEXT.len() + 1, || Cursor::new(TEXT));
    leave(site.submissions.submit(&site.store, told.of(cut))).await;
    site.submissions.finish().await;
    assert_eq!(told.take(), ["not stored"]);
    assert_eq!(site.count("outbound_messages").await, 1);

    // Those that never have a turn, polled or not.
    let gate = Arc::new(Gate::default());
    for _ in 0..SUBMISSIONS_ACCEPTED_AT_ONCE {
        let gate = Arc::clone(&gate);
        let text = move || Gated {
            gate: Arc::clone(&gate),
            text: Cursor::new(TEXT),
        };
        let mail = with_text(&["a@example.net"], TEXT.len(), text);
        leave(site.submissions.submit(&site.store, mail)).await;
    }
    leave(site.submissions.submit(&site.store, told.of(mail(&to)))).await;
    drop(site.submissions.submit(&site.store, told.of(mail(&to))));
    assert_eq!(told.take(), ["given up", "given up"]);
    *gate.is_open.lock().expect("no panic") = true;
    gate.opened.notify_all();
    site.submissions.finish().await;

    site.store
        .fail_wal_sync(DatabaseName::Queue, WalSync::File)
        .expect("open");
    leave(site.submissions.submit(&site.store, told.of(mail(&to)))).await;
    site.submissions.finish().await;
    assert_eq!(told.take(), ["unknown"]);
}

/// What is not stored counts nothing, and what may be stored counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_submission_has_the_places_of_what_is_stored_and_none_is_taken_without_them() {
    let site = Site::new("places").await;
    let limits = SendingLimits {
        per_minute: 5,
        ..widest_limits()
    };
    let identity = SendingIdentityId::from_allocated(NonZeroU64::MIN);
    let left = || {
        (1..=5)
            .rev()
            .find(|more| site.counts.look(identity, &limits, *more).is_ok())
            .unwrap_or(0)
    };
    let submit = async |to: &[&str]| {
        let mail = SubmittedMail { limits, ..mail(to) };
        site.submissions.submit(&site.store, mail).await
    };

    let to = ["a@example.net", "A@example.net", "user01@example.org"];
    submit(&to).await.expect("queued");
    assert_eq!(left(), 3, "one address counts once, and a local one too");

    let four = [
        "a@example.net",
        "b@example.net",
        "c@example.net",
        "d@example.net",
    ];
    let refused = submit(&four).await.expect_err("one more than are left");
    let minute = SendingPeriod::Minute;
    assert!(
        matches!(refused, SubmitError::NoPlaces(NoPlaces::Now(period)) if period == minute),
        "{refused:?}"
    );
    assert!(refused.is_temporary() && !refused.may_be_stored());
    let six = [&four[..], &["e@example.net", "f@example.net"]].concat();
    let refused = submit(&six).await.expect_err("more than a minute has");
    assert!(
        matches!(refused, SubmitError::NoPlaces(NoPlaces::Ever(period)) if period == minute),
        "{refused:?}"
    );
    assert!(!refused.is_temporary());
    assert_eq!(site.count("outbound_messages").await, 1);

    let given_up = SubmittedMail {
        limits,
        may_be_stored: Box::new(|| false),
        ..mail(&to)
    };
    let given_up = site.submissions.submit(&site.store, given_up).await;
    given_up.expect_err("given up");
    let refused = "CREATE TRIGGER refuse BEFORE INSERT ON outbound_messages
         BEGIN SELECT raise(ABORT, 'refused'); END";
    site.store
        .tamper(DatabaseName::Queue, refused)
        .await
        .expect("open");
    submit(&to).await.expect_err("not stored");
    site.store
        .tamper(DatabaseName::Queue, "DROP TRIGGER refuse")
        .await
        .expect("open");
    assert_eq!(left(), 3, "nothing was stored");

    // Two at the same moment, and places for one.
    let three = &four[..3];
    let (first, second) = tokio::join!(submit(three), submit(three));
    assert!(first.is_ok() != second.is_ok(), "{first:?} {second:?}");
    assert_eq!(left(), 0);

    site.clock.elapse(Duration::from_secs(2 * 60));
    site.store
        .fail_wal_sync(DatabaseName::Queue, WalSync::File)
        .expect("open");
    let unknown = submit(&to).await.expect_err("nobody can know");
    assert!(unknown.may_be_stored(), "{unknown:?}");
    assert_eq!(left(), 3, "it may be there");
}

fn refused(address: String) -> SuppressedRecipient {
    SuppressedRecipient {
        address,
        by: SuppressedBy {
            cause: SuppressionCause::InvalidAddress,
            failure: DeliveryId::from_allocated(NonZeroU64::MIN),
            expires_at_unix_ms: None,
        },
    }
}

/// For accounts of this server, another one, or both.
#[tokio::test(flavor = "multi_thread")]
async fn a_recipient_that_was_refused_has_its_record_with_the_message_alone() {
    let site = Site::new("suppressed").await;
    let mut number = 0;
    for to in [
        &["a@example.net"][..],
        &["user01@example.org"],
        &["user01@example.org", "a@example.net"],
    ] {
        let gone = &*format!("gone{number}@example.net");
        let limits = SendingLimits {
            per_message: u32::try_from(to.len()).expect("small"),
            ..widest_limits()
        };
        let mail = SubmittedMail {
            limits,
            suppressed: vec![refused(gone.to_owned())],
            ..mail(to)
        };
        let queued = site.submissions.submit(&site.store, mail).await;
        let message = queued.expect("queued");
        number += to.len() as u64 + 1;
        assert_eq!(site.status(number).await, DeliveryStatus::Suppressed);
        let id = DeliveryId::from_allocated(NonZeroU64::new(number).expect("not zero"));
        let record = delivery_record(&site.store, id).await.expect("read");
        let record = record.expect("it is there");
        assert_eq!((&*record.recipient, record.message), (gone, Some(message)));
    }
    assert_eq!(site.count("outbound_recipients").await, 2);
}

/// On one thread, so that none is recorded before all were noted.
#[tokio::test]
async fn refusals_without_a_message_wait_in_a_number_that_has_an_end() {
    let site = Site::new("noted").await;
    let source = Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN));
    for number in 0..=SUPPRESSED_RECORDS_WAITING_MAX {
        let recipients = vec![refused(format!("gone{number}@example.net"))];
        site.submissions
            .note_suppressed(&site.store, source, AT, recipients);
    }
    site.submissions.finish().await;
    let most = i64::try_from(SUPPRESSED_RECORDS_WAITING_MAX).expect("small");
    assert_eq!(site.count("delivery_records").await, most);
    // There is room again.
    let last = vec![refused("last@example.net".to_owned())];
    site.submissions
        .note_suppressed(&site.store, source, AT, last);
    site.submissions.finish().await;
    assert_eq!(site.count("delivery_records").await, most + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_taken_while_the_clock_is_behind_does_not_expire_when_it_is_set() {
    let site = Site::new("behind").await;
    site.store.maintain(&NoAlerts).await.expect("open");
    let mail = mail(&["a@example.net"]);
    let behind = AT - 2 * i64::try_from(mail.lifetime.as_millis()).expect("small");
    site.clock.set(behind);
    let mail = SubmittedMail {
        submitted_at_unix_ms: behind,
        ..mail
    };
    let queued = site.submissions.submit(&site.store, mail).await;
    queued.expect("queued");
    site.clock.set(AT);
    assert_eq!(
        site.outbound.expire(&site.store, AT).await.expect("read"),
        0
    );
    let claimed = site.outbound.claim(&site.store, AT, &BTreeSet::new()).await;
    assert!(claimed.expect("read").is_some());
}
