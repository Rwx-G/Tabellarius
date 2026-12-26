//! An account written by the build before the mail of an account was counted:
//! its database has none of the tables that came with that. Its files are in
//! `fixtures/account-before-usage/`, whose `README.md` tells how they were
//! made.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tabellarius_delivery::{Delivery, IncomingMessage, Recipient, ReturnPath};
use tabellarius_pim::{AddressKey, PimFamily, PimOp, Recipient as Correspondent, is_known};
use tabellarius_spam::statistics::{AccountStatistics, Label};
use tabellarius_spam::{AccountRound, Layers, SpamFamily, VerdictRecord};
use tabellarius_store::{
    Batch, ChangePosition, DatabaseName, Departed, DerivedBuild, FlagAction, FlagChange, Keyword,
    MailboxName, MailboxOp, MailboxRole, Store, WhichMessage,
};
use tabellarius_types::actor::Origin;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::CHANGE_LOG_RETENTION;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, ManualClock};

#[path = "support/filter.rs"]
mod filter;
#[path = "support/learned.rs"]
mod learned;
mod support;

use support::{change, check_mail, mailbox_of, start, system};

/// When the account was written.
const AT: i64 = 1_796_515_200_000;
/// The bodies of its messages: the last is that of the first.
const LENGTHS: [usize; 5] = [0, 100, 200, 300, 0];

/// A copy of the files, removed on drop.
struct Copy(PathBuf);

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Copies a tree with the modes a data directory has, which git and some
/// mounts do not keep.
fn copy_tree(from: &Path, to: &Path) {
    let set = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(to, mode).expect("set");
    };
    if from.is_dir() {
        std::fs::create_dir_all(to).expect("created");
        for entry in std::fs::read_dir(from).expect("listed") {
            let entry = entry.expect("an entry");
            copy_tree(&entry.path(), &to.join(entry.file_name()));
        }
        set(0o700);
    } else {
        std::fs::write(to, std::fs::read(from).expect("read")).expect("written");
        set(0o600);
    }
}

fn copy(label: &str) -> Copy {
    let name = format!("tabellarius-older-{label}-{}", std::process::id());
    let copy = Copy(std::env::temp_dir().join(name));
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/account-before-usage");
    copy_tree(&fixture.join("data"), &copy.0.join("data"));
    copy
}

fn text(number: i64, length: usize) -> String {
    let answered = number - 1;
    let body = "x".repeat(length);
    format!(
        "Message-ID: <{number}@example.org>\r\nReferences: <{answered}@example.org>\r\n\
         Subject: old mail\r\n\r\n{body}\r\n"
    )
}

/// The sizes of the messages the older build delivered.
fn sizes() -> Vec<u64> {
    let stored =
        |(number, length)| ("Return-Path: <>\r\n".len() + text(number, length).len()) as u64;
    [0, 1, 2, 3, 0]
        .into_iter()
        .zip(LENGTHS)
        .map(stored)
        .collect()
}

async fn the_account(store: &Store, directory: &tabellarius_directory::Directory) -> AccountId {
    let accounts = directory.snapshot().accounts().clone();
    let account = *accounts.keys().next().expect("the one account");
    let members = store
        .memberships(
            account,
            mailbox_of(store, account, MailboxRole::Inbox).await,
            1..=u32::MAX,
        )
        .await
        .expect("read");
    let found: Vec<u64> = members.iter().map(|member| member.size).collect();
    assert_eq!(found, sizes());
    account
}

/// What a session reads before any op wrote with this build.
#[tokio::test(flavor = "multi_thread")]
async fn the_mail_is_there_and_is_counted_before_anything_changes() {
    let copy = copy("read");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT));
    let (store, directory) = start(&copy.0, clock).await;
    let account = the_account(&store, &directory).await;
    assert_eq!(check_mail(&store, account).await, LENGTHS.len());
    let total: u64 = sizes().iter().sum();
    assert_eq!(store.mail_usage(account).await.expect("read"), total);
    let inbox = mailbox_of(&store, account, MailboxRole::Inbox).await;
    let mailboxes = store.mailboxes(account).await.expect("read");
    assert!(mailboxes.iter().all(|mailbox| mailbox.subscribed));
    let gone = store.vanished(account, inbox, ChangePosition::after_modseq(0));
    assert_eq!(gone.await.expect("read"), []);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_counts_the_messages_that_were_there() {
    let copy = copy("delivery");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT + 1_000));
    let (store, directory) = start(&copy.0, Arc::clone(&clock)).await;
    let account = the_account(&store, &directory).await;
    let received = text(4, 10);
    let message = IncomingMessage::mail(
        &ReturnPath::null(),
        &[],
        OriginalClient::default(),
        AT + 1_000,
        received.len(),
        Cursor::new(received),
    );
    let delivered = Delivery::new(clock)
        .deliver(
            &store,
            &directory,
            message,
            &[Recipient { account, tag: None }],
        )
        .await
        .expect("delivered");
    assert_eq!(delivered.place.uid, 6);
    assert_eq!(check_mail(&store, account).await, 6);
    // Those that were there were never judged, and the new one was.
    for uid in 1..=6 {
        let mailbox = MailboxName::parse("INBOX").expect("a name");
        let which = WhichMessage::Place { mailbox, uid };
        let found = store.judged_messages(account, which).await.expect("read");
        let judged: Vec<_> = found.iter().map(|one| one.verdict.is_some()).collect();
        assert_eq!(judged, [uid == 6], "{uid}");
    }
}

/// It has no table of examples: the counts wait for their builder, and the first
/// message that comes has them built.
#[tokio::test(flavor = "multi_thread")]
async fn it_learns_and_its_mail_is_judged_by_that() {
    let copy = copy("learns");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT + 1_000));
    let (store, directory) = start(&copy.0, Arc::clone(&clock)).await;
    let account = the_account(&store, &directory).await;
    let statistics = AccountStatistics::new(&store, || true);
    let layers = Layers::none().then_account(AccountRound::new().with(statistics));
    let delivery = filter::judged_by(clock, layers);
    let judged = async |uid: u32, text: &str| {
        let length = text.len();
        let (client, text) = (OriginalClient::default(), Cursor::new(text.to_owned()));
        let from = ReturnPath::null();
        let message = IncomingMessage::mail(&from, &[], client, AT + 1_000, length, text);
        let to = [Recipient { account, tag: None }];
        let delivered = delivery.deliver(&store, &directory, message, &to).await;
        assert_eq!(delivered.expect("delivered").place.uid, uid);
        let mailbox = MailboxName::parse("INBOX").expect("a name");
        let which = WhichMessage::Place { mailbox, uid };
        let found = store.judged_messages(account, which).await.expect("read");
        let verdict = found[0].verdict.as_deref().expect("it was judged");
        VerdictRecord::from_bytes(verdict).expect("of this build")
    };
    let is_waiting = async || {
        let name = DatabaseName::Account(account);
        let build = store.derived_build::<SpamFamily>(name, "spam_tokens").await;
        build.expect("read") != DerivedBuild::Done
    };
    let spam = "Subject: Cheap watches\r\n\r\nBuy the best cheap watches online today\r\n";
    let wanted = "Subject: Lunch\r\n\r\nShall we have lunch near the station at noon\r\n";
    assert!(is_waiting().await, "the older build had no such table");
    let first = judged(6, spam).await;
    assert!(!is_waiting().await);
    assert_eq!(first.signals, []);
    assert!(
        first
            .layers
            .iter()
            .all(|layer| layer.not_evaluated.is_none())
    );

    // The first message was there before the table.
    let examples = [(1, Label::Wanted, wanted), (6, Label::Spam, spam)];
    let examples =
        examples.map(|(id, label, text)| learned::example(&store, id, label, text.as_bytes()));
    learned::learn(&store, account, &examples).await;
    let second = judged(7, spam).await;
    let [signal] = &second.signals[..] else {
        panic!("{:?}", second.signals);
    };
    let detail = signal.detail.as_deref().expect("it says why");
    assert!(
        detail.contains("learned from 1 spam and 1 wanted"),
        "{detail}"
    );
    assert_eq!(check_mail(&store, account).await, 7);
}

/// It has neither floors nor what wakes a session, until this build gives them.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_stays_in_sync_with_it() {
    let copy = copy("sync");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT + 1_000));
    let (store, directory) = start(&copy.0, clock).await;
    let account = the_account(&store, &directory).await;
    let inbox = mailbox_of(&store, account, MailboxRole::Inbox).await;
    let start = ChangePosition::after_modseq(0);
    let departed = async || store.departed(account, inbox, start).await.expect("read");
    assert_eq!(departed().await, Departed::Recorded(vec![]));
    let mut subscription = store.subscribe(account).expect("open");
    let remove = MailboxOp::remove_messages(inbox, vec![2, 3]);
    change(&store, account, AT + 1_000, remove).await;
    subscription.changed().await.expect("told");
    let Departed::Recorded(gone) = departed().await else {
        panic!("nothing was pruned");
    };
    assert_eq!(gone.iter().map(|gone| gone.uid).collect::<Vec<_>>(), [2, 3]);
    let retention = i64::try_from(CHANGE_LOG_RETENTION.as_millis()).expect("small");
    let now = AT + retention + 2_000;
    store.prune_changes(account, now).await.expect("pruned");
    assert_eq!(departed().await, Departed::Unknown);
    let absent = store.absent_uids(account, inbox, 1..=u32::MAX).await;
    let absent = absent.expect("read").expect("it is there");
    let absent = absent.ranges.into_iter().flatten();
    assert!(absent.eq([2, 3]));
}

/// Every op takes mail that the older build stored.
#[tokio::test(flavor = "multi_thread")]
async fn the_mail_is_changed_like_any_other() {
    let copy = copy("changes");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT + 1_000));
    let (store, directory) = start(&copy.0, clock).await;
    let account = the_account(&store, &directory).await;
    let inbox = mailbox_of(&store, account, MailboxRole::Inbox).await;
    let archive = mailbox_of(&store, account, MailboxRole::Archive).await;
    let trash = mailbox_of(&store, account, MailboxRole::Trash).await;
    let seen = FlagChange {
        action: FlagAction::Add,
        keywords: BTreeSet::from([Keyword::SEEN]),
        deleted: true,
    };
    for op in [
        MailboxOp::change_flags(inbox, vec![1, 2], seen),
        MailboxOp::copy_messages(inbox, archive, vec![2]),
        MailboxOp::expunge(inbox, vec![1, 2, 3]),
        MailboxOp::move_messages(inbox, archive, vec![4]),
        // The first one, whose bytes the last one shares.
        MailboxOp::remove_messages(trash, vec![1]),
    ] {
        change(&store, account, AT + 1_000, op).await;
    }
    assert_eq!(check_mail(&store, account).await, 4);
    let left: u64 = sizes()[1..].iter().sum();
    assert_eq!(store.mail_usage(account).await.expect("read"), left);
}

/// It has no address book until this build opens it.
#[tokio::test(flavor = "multi_thread")]
async fn it_knows_nobody_until_the_user_writes_to_somebody() {
    let copy = copy("books");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT + 1_000));
    let (store, directory) = start(&copy.0, clock).await;
    let account = the_account(&store, &directory).await;
    let knows = async || {
        let friend = AddressKey::of("friend@example.net").expect("a key");
        is_known(&store, account, friend).await.expect("read")
    };
    assert!(!knows().await);
    let mut batch = Batch::new(system(), Origin::User, AT + 1_000);
    for op in PimOp::record(Correspondent::new("friend@example.net", None)) {
        batch.push::<PimFamily>(op);
    }
    tabellarius_pim::carry(&mut batch);
    let committed = store.submit(DatabaseName::Account(account), batch).await;
    committed.expect("committed");
    assert!(knows().await);
}
