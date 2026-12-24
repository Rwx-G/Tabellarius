//! What `append` promises (story 3.7), where it differs from a delivery. What
//! the two share, such as the turns, is tested in `deliver.rs`.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_delivery::{
    AppendError, AppendTarget, AppendedBytes, Delivery, DeliveryError, IncomingMessage, Recipient,
    ReturnPath,
};
use tabellarius_directory::{AccountChange, Directory};
use tabellarius_store::{
    DatabaseName, DeliveredMessage, Keyword, MailboxName, MailboxOp, MailboxRole, PausePoint, Store,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId};
use tabellarius_types::limits::{DELIVERY_BLOB_WRITES_MAX, MESSAGE_KEYWORDS_MAX_BYTES};
use tabellarius_types::peer::OriginalClient;

mod support;

use support::{add_account, change, check_mail, domain, mailbox_of, start, system};

const AT: i64 = 1_796_515_200_000;
/// How long a test waits for what must come. It is no measure of speed.
const WAIT: Duration = Duration::from_secs(120);

struct Site {
    root: PathBuf,
    store: Arc<Store>,
    directory: Directory,
    delivery: Delivery,
    user: AccountId,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new(label: &str) -> Self {
        let name = format!("tabellarius-append-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let clock = Arc::new(ManualClock::new(AT));
        let (store, directory) = start(&root, clock.clone()).await;
        let user = add_account(&store, &directory, AT, "user01").await;
        Self {
            root,
            store,
            directory,
            delivery: Delivery::new(clock),
            user,
        }
    }

    async fn target(&self, role: MailboxRole) -> AppendTarget {
        AppendTarget {
            actor: Actor::new(Principal::Account(self.user)),
            account: self.user,
            mailbox: mailbox_of(&self.store, self.user, role).await,
            keywords: [Keyword::SEEN].into(),
            deleted: false,
        }
    }

    async fn append(
        &self,
        target: AppendTarget,
        text: &'static [u8],
    ) -> Result<DeliveredMessage, AppendError> {
        let (delivery, message) = (&self.delivery, bytes(text.len(), text));
        delivery
            .append(&self.store, &self.directory, target, message, text.len())
            .await
    }

    fn arm(&self, point: PausePoint) {
        self.store.arm_pause(point).expect("open");
    }

    fn release(&self, point: PausePoint) {
        self.store.release_pause(point).expect("open");
    }

    async fn wait_paused(&self, point: PausePoint) {
        let store = Arc::clone(&self.store);
        let paused = tokio::task::spawn_blocking(move || store.wait_paused(point, WAIT));
        assert!(paused.await.expect("waited").expect("open"), "{point:?}");
    }

    /// The blob files of the User, the only one there is.
    fn blobs(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut open = vec![self.root.join("data").join("accounts")];
        while let Some(directory) = open.pop() {
            for entry in std::fs::read_dir(directory).expect("listed") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    open.push(path);
                } else if path.iter().any(|name| name == "blobs") {
                    found.push(path);
                }
            }
        }
        found
    }

    async fn check(&self, messages: usize) {
        assert_eq!(check_mail(&self.store, self.user).await, messages);
        assert_eq!(self.delivery.places_in_use(), 0);
        assert_eq!(self.delivery.memory_in_use(), 0);
    }
}

fn bytes(size: usize, text: &'static [u8]) -> AppendedBytes {
    AppendedBytes {
        received_at_unix_ms: AT - 5_000,
        size,
        bytes: Box::new(Cursor::new(text)),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_stored_as_it_is_with_its_flags_where_the_user_said() {
    let site = Site::new("stored").await;
    // The second would get an empty line before it below a trace header.
    let texts: [&[u8]; 3] = [
        b"Subject: sent\r\nMessage-ID: <1@example.org>\r\n\r\nHello",
        b" \r\nx",
        b"",
    ];
    for (text, uid) in texts.into_iter().zip(1..) {
        let mut target = site.target(MailboxRole::Sent).await;
        target.deleted = uid == 2;
        let mailbox = target.mailbox;
        let place = site.append(target, text).await.expect("appended");
        assert_eq!((place.mailbox, place.uid), (mailbox, uid));
        let row = site.store.message(site.user, place.id).await;
        let row = row.expect("read").expect("a row");
        assert_eq!(row.received_at_unix_ms, AT - 5_000);
        assert!(row.client == OriginalClient::default());
        let body = site
            .store
            .open_account_blob(site.user, row.blob, Vec::new());
        assert_eq!(body.await.expect("opened").1, text);
        let member = site.store.memberships(site.user, mailbox, uid..=uid).await;
        let member = member.expect("read").pop().expect("a member");
        assert_eq!(member.message, place.id);
        assert_eq!(member.keywords, [Keyword::SEEN].into());
        assert_eq!(member.deleted, uid == 2);
        assert_eq!(member.received_at_unix_ms, AT - 5_000);
    }
    site.check(3).await;
}

/// It has the reading and the threads of a delivery, but not its origin.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_the_user_sent_joins_the_thread_and_the_log_says_who_did_it() {
    let site = Site::new("thread").await;
    let received = b"Subject: Lunch\r\nMessage-ID: <1@example.org>\r\n\r\nx";
    let (path, client) = (ReturnPath::null(), OriginalClient::default());
    let message = IncomingMessage::mail(&path, &[], client, AT, received.len(), &received[..]);
    let to = Recipient {
        account: site.user,
        tag: None,
    };
    let delivered = site
        .delivery
        .deliver(&site.store, &site.directory, message, &[to])
        .await
        .expect("delivered");
    let target = site.target(MailboxRole::Sent).await;
    let answer = b"Subject: Re: Lunch\r\nIn-Reply-To: <1@example.org>\r\n\r\ny";
    let place = site.append(target, answer).await.expect("appended");
    assert_eq!(place.thread, delivered.place.thread);
    let origins: Vec<i64> = site
        .store
        .read(DatabaseName::Account(site.user), |connection| {
            connection
                .prepare("SELECT origin FROM oplog ORDER BY seq DESC LIMIT 2")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    let [appended, delivered] = origins[..] else {
        panic!("{origins:?}");
    };
    assert_eq!(delivered, 3, "a delivery");
    assert_ne!(appended, delivered);
    site.check(2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_cannot_be_appended_leaves_nothing() {
    let site = Site::new("refused").await;
    let target = site.target(MailboxRole::Drafts).await;
    let append = async |target: AppendTarget, message, size_max| {
        site.delivery
            .append(&site.store, &site.directory, target, message, size_max)
            .await
            .expect_err("refused")
    };
    let error = append(target.clone(), bytes(6, b"Hello!"), 5).await;
    assert!(matches!(error, AppendError::TooLarge), "{error}");
    for (size, text) in [(4, &b"Hello"[..]), (6, b"Hello")] {
        let error = append(target.clone(), bytes(size, text), 10).await;
        let is_unreadable = matches!(error, AppendError::Delivery(DeliveryError::Unreadable(_)));
        assert!(is_unreadable, "{error}");
    }

    let gone = AppendTarget {
        mailbox: MailboxId::from_allocated(NonZeroU64::new(99).expect("not zero")),
        ..target.clone()
    };
    let error = append(gone, bytes(1, b"x"), 1).await;
    assert!(matches!(error, AppendError::NoSuchMailbox), "{error}");

    let keywords = 0..=MESSAGE_KEYWORDS_MAX_BYTES / 100;
    let keyword = |number| Keyword::parse(&format!("{number:0>100}")).expect("a keyword");
    let flagged = AppendTarget {
        keywords: keywords.map(keyword).collect(),
        ..target.clone()
    };
    let error = append(flagged, bytes(1, b"x"), 1).await;
    assert!(matches!(error, AppendError::TooManyKeywords), "{error}");

    let nobody = AppendTarget {
        account: AccountId::from_allocated(NonZeroU64::new(99).expect("not zero")),
        ..target.clone()
    };
    let error = append(nobody, bytes(1, b"x"), 1).await;
    let is_unknown = matches!(error, AppendError::Delivery(DeliveryError::NoSuchAccount));
    assert!(is_unknown, "{error}");

    let address = Address::new("user01", domain()).expect("an address");
    site.directory
        .change_account(&site.store, system(), AT, address, AccountChange::Delete)
        .await
        .expect("closed");
    let error = append(target, bytes(1, b"x"), 1).await;
    let is_closed = matches!(error, AppendError::Delivery(DeliveryError::AccountClosed));
    assert!(is_closed, "{error}");
    site.check(0).await;
}

/// Another session deletes the Mailbox between the writing of the blob and
/// the commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_deleted_meanwhile_is_said_to_be_gone() {
    let site = Site::new("deleted").await;
    let create = MailboxOp::create_mailbox(MailboxName::parse("Work").expect("a name"));
    let MailboxOp::CreateMailbox(created) = change(&site.store, site.user, AT, create).await else {
        panic!("another op");
    };
    let work = created.mailbox().expect("prepared");
    let target = AppendTarget {
        mailbox: work,
        ..site.target(MailboxRole::Sent).await
    };
    let point = PausePoint::AccountBlobSealed;
    site.arm(point);
    let delete = async {
        site.wait_paused(point).await;
        change(&site.store, site.user, AT, MailboxOp::delete_mailbox(work)).await;
        site.release(point);
    };
    let (appended, ()) = tokio::join!(site.append(target, b"x"), delete);
    let error = appended.expect_err("refused");
    assert!(matches!(error, AppendError::NoSuchMailbox), "{error}");
    site.check(0).await;
}

/// Appends a message whose blob is collected `times` times between its writing
/// and the commit of the op that names it.
async fn append_while_collecting(
    site: &Site,
    times: usize,
) -> Result<DeliveredMessage, AppendError> {
    let target = site.target(MailboxRole::Sent).await;
    let (written, sealed) = (
        PausePoint::AccountWriterCommit,
        PausePoint::AccountBlobSealed,
    );
    site.arm(written);
    let collect = async {
        for time in 1..=times {
            site.wait_paused(written).await;
            let blobs = site.blobs();
            assert_eq!(blobs.len(), 1);
            std::fs::remove_file(&blobs[0]).expect("removed");
            if time == times {
                site.release(written);
                break;
            }
            // Both points in turn, so that the append cannot go past one while
            // the test arms it.
            site.arm(sealed);
            site.release(written);
            site.wait_paused(sealed).await;
            site.arm(written);
            site.release(sealed);
        }
    };
    tokio::join!(site.append(target, b"collected"), collect).0
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_collected_before_the_commit_is_written_again() {
    let site = Site::new("collected").await;
    append_while_collecting(&site, DELIVERY_BLOB_WRITES_MAX - 1)
        .await
        .expect("appended");
    // Reads the bytes of the message too.
    site.check(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_collected_each_time_fails_the_append_and_leaves_nothing() {
    let site = Site::new("collected-always").await;
    let error = append_while_collecting(&site, DELIVERY_BLOB_WRITES_MAX).await;
    let error = error.expect_err("refused");
    let is_not_stored = matches!(error, AppendError::Delivery(DeliveryError::NotStored(_)));
    assert!(is_not_stored, "{error}");
    site.check(0).await;
}

/// A message is read again whole for what its row left out: one at a time,
/// whoever asks, and mail is taken meanwhile.
#[tokio::test]
async fn one_message_is_read_again_at_a_time_and_mail_does_not_wait_for_it() {
    const TEXT: &[u8] = b"Message-ID: <again@example.org>\r\nSubject: again\r\n\r\ntext\r\n";
    let site = Site::new("again").await;
    let target = site.target(MailboxRole::Archive).await;
    let mailbox = target.mailbox;
    site.append(target, TEXT).await.expect("appended");
    let read = site.store.message_rows(site.user, mailbox, vec![1]);
    let rows = read.await.expect("read").rows;

    let (begins, begun) = tokio::sync::oneshot::channel();
    let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
    let again = &site.delivery;
    let first = again.read_again(&site.store, site.user, &rows[0], move |text, bytes| {
        begins.send(()).expect("waited for");
        may_go_on.recv().expect("told to go on");
        Ok((text.message_id.clone(), bytes.to_vec()))
    });
    let second = again.read_again(&site.store, site.user, &rows[0], |_, bytes| Ok(bytes.len()));
    let (mut first, mut second) = (std::pin::pin!(first), std::pin::pin!(second));
    tokio::select! {
        _ = &mut first => panic!("it was not told to go on"),
        begun = begun => begun.expect("begun"),
    }
    let target = site.target(MailboxRole::Archive).await;
    tokio::select! {
        _ = &mut second => panic!("two are read at once"),
        appended = site.append(target, TEXT) => drop(appended.expect("appended")),
    }

    go_on.send(()).expect("it waits");
    let (message_id, bytes) = first.await.expect("read");
    assert_eq!(message_id.as_deref(), Some("again@example.org"));
    assert_eq!(bytes, TEXT);
    assert_eq!(second.await.expect("read"), TEXT.len());
}
