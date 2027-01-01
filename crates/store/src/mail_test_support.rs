//! What the tests of the ops of the Mailboxes share: a store with one account
//! that has its Mailboxes, and the state of its mail as the reads tell it.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId};
use tabellarius_types::peer::OriginalClient;

use crate::blobs::{account_blob_relative, account_blob_root};
use crate::lifecycle::LifecycleRegistry;
use crate::test_families::{create_test_account, test_master_keys};
use crate::{
    AppendedMessage, Asked, Batch, ChangePosition, Committed, DatabaseName, DeliveredMessage,
    KeyringFamily, Keyword, Mailbox, MailboxError, MailboxFamily, MailboxKey, MailboxName,
    MailboxOp, MailboxRole, Membership, MessageDetails, MessageFields, MessageFlags,
    MessageMetadata, NewMessage, Registry, SequenceFamily, StatusItem, Store, StoreError,
    VanishedUid,
};

pub(crate) const AT: i64 = 1_796_515_200_000;

pub(crate) fn account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN)
}

pub(crate) fn database() -> DatabaseName {
    DatabaseName::Account(account())
}

pub(crate) fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(test);
}

fn registry() -> Registry {
    Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<MailboxFamily>()
        .build()
        .expect("families")
}

pub(crate) struct Site {
    root: PathBuf,
    store: Option<Store>,
    pub(crate) clock: Arc<ManualClock>,
}

impl Drop for Site {
    fn drop(&mut self) {
        drop(self.store.take());
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The flags of a message in a Mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReadFlags {
    pub(crate) uid: u32,
    modseq: u64,
    deleted: bool,
    keywords: BTreeSet<String>,
}

impl From<&Membership> for ReadFlags {
    fn from(member: &Membership) -> Self {
        let keywords = member.keywords.iter().map(|word| word.as_str().to_owned());
        Self {
            uid: member.uid,
            modseq: member.modseq,
            deleted: member.deleted,
            keywords: keywords.collect(),
        }
    }
}

impl From<&MessageFlags> for ReadFlags {
    fn from(flags: &MessageFlags) -> Self {
        Self {
            uid: flags.uid,
            modseq: flags.modseq,
            deleted: flags.deleted,
            keywords: flags.keywords().map(str::to_owned).collect(),
        }
    }
}

/// What the reads tell of a Mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReadMailbox {
    pub(crate) mailbox: Mailbox,
    pub(crate) messages: u64,
    pub(crate) unseen: u64,
    pub(crate) deleted: u64,
    pub(crate) members: Vec<Membership>,
    pub(crate) vanished: Vec<VanishedUid>,
}

impl Site {
    /// A store with an account whose Mailboxes were created.
    pub(crate) async fn open(label: &str) -> Self {
        let site = Self::open_empty(label).await;
        site.submit(AT, Origin::System, [MailboxOp::create_role_mailboxes(1)])
            .await
            .expect("created");
        site
    }

    pub(crate) async fn open_empty(label: &str) -> Self {
        // Two tests may choose one label, and run at once.
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("tabellarius-mail-{label}-{}-{number}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let data = root.join("data");
        std::fs::create_dir_all(&data).expect("created");
        let keys = test_master_keys(&root.join("credentials")).expect("the test KEK");
        let clock = Arc::new(ManualClock::new(AT));
        let store = Store::open(data, keys, Arc::new(registry()), Arc::clone(&clock) as _)
            .await
            .expect("opened");
        create_test_account(&store, account())
            .await
            .expect("created");
        Self {
            root,
            store: Some(store),
            clock,
        }
    }

    pub(crate) fn store(&self) -> &Store {
        self.store.as_ref().expect("open")
    }

    /// The files of the blobs of the messages, in the order these came.
    pub(crate) async fn blob_files(&self) -> Vec<PathBuf> {
        let root = account_blob_root(&self.root.join("data"), account());
        let blobs = self.rows("SELECT blob_id FROM messages ORDER BY id").await;
        let file = |blob: &Vec<String>| {
            let id = blob[0].parse().expect("a blob id");
            root.join(account_blob_relative(&id))
        };
        blobs.iter().map(file).collect()
    }

    pub(crate) async fn submit(
        &self,
        at: i64,
        origin: Origin,
        ops: impl IntoIterator<Item = MailboxOp>,
    ) -> Result<Committed, StoreError> {
        let mut batch = Batch::new(Actor::new(Principal::System), origin, at);
        for op in ops {
            batch.push::<MailboxFamily>(op);
        }
        self.store().submit(database(), batch).await
    }

    /// Commits `op` as a User does.
    pub(crate) async fn act(&self, at: i64, op: MailboxOp) -> Result<MailboxOp, MailboxError> {
        match self.submit(at, Origin::User, [op]).await {
            Ok(committed) => Ok(committed.op::<MailboxFamily>(0).expect("an op").clone()),
            Err(error) => Err(refusal(error)),
        }
    }

    /// A message of `size` bytes, all `fill`: two with the same have one blob.
    /// `fill` is its Message-ID too, and `answers` that of another, which its
    /// `In-Reply-To` names.
    pub(crate) async fn message(
        &self,
        mailbox: MailboxId,
        (size, fill): (usize, u8),
        keywords: &[&str],
        answers: Option<&str>,
    ) -> AppendedMessage {
        let bytes = vec![fill; size];
        let blob = self
            .store()
            .write_account_blob(account(), std::io::Cursor::new(bytes))
            .await
            .expect("written");
        AppendedMessage {
            mailbox,
            message: NewMessage {
                blob,
                received_at_unix_ms: AT,
                client: OriginalClient::default(),
                metadata: metadata(&char::from(fill).to_string(), "", answers),
                answers: answers.map(str::to_owned).into_iter().collect(),
            },
            keywords: keywords_of(keywords),
            deleted: false,
        }
    }

    /// The op that appends [`Site::message`].
    pub(crate) async fn append_op(
        &self,
        mailbox: MailboxId,
        content: (usize, u8),
        keywords: &[&str],
        answers: Option<&str>,
    ) -> MailboxOp {
        let message = self.message(mailbox, content, keywords, answers).await;
        MailboxOp::append_message(message)
    }

    /// Appends a message of ten bytes.
    pub(crate) async fn append(
        &self,
        at: i64,
        mailbox: MailboxId,
        fill: u8,
        keywords: &[&str],
    ) -> DeliveredMessage {
        let op = self.append_op(mailbox, (10, fill), keywords, None).await;
        match self.act(at, op).await.expect("appended") {
            MailboxOp::AppendMessage(op) => op.place().expect("prepared"),
            other => panic!("{other:?}"),
        }
    }

    pub(crate) async fn role(&self, role: MailboxRole) -> MailboxId {
        let mailboxes = self.store().mailboxes(account()).await.expect("read");
        let found = mailboxes.iter().find(|mailbox| mailbox.role == Some(role));
        found.expect("every account has it").id
    }

    pub(crate) async fn create(&self, name: &str) -> MailboxId {
        let op = MailboxOp::create_mailbox(named(name));
        match self.act(AT, op).await.expect("created") {
            MailboxOp::CreateMailbox(op) => op.mailbox().expect("prepared"),
            other => panic!("{other:?}"),
        }
    }

    /// The UIDs in `mailbox`.
    pub(crate) async fn uids(&self, mailbox: MailboxId) -> Vec<u32> {
        self.members(mailbox).await.iter().map(|m| m.uid).collect()
    }

    pub(crate) async fn members(&self, mailbox: MailboxId) -> Vec<Membership> {
        let mut members: Vec<Membership> = Vec::new();
        loop {
            let first = members.last().map_or(1, |last| last.uid + 1);
            let page = self
                .store()
                .memberships(account(), mailbox, first..=u32::MAX)
                .await
                .expect("read");
            if page.is_empty() {
                return members;
            }
            members.extend(page);
        }
    }

    pub(crate) async fn usage(&self) -> u64 {
        self.store().mail_usage(account()).await.expect("read")
    }

    pub(crate) async fn mailbox(&self, mailbox: MailboxId) -> Mailbox {
        let found = self.store().mailbox(account(), MailboxKey::Id(mailbox));
        found.await.expect("read").expect("there")
    }

    /// The flags that came or changed past `from`, in the order they did.
    pub(crate) async fn changed(
        &self,
        mailbox: MailboxId,
        mut from: ChangePosition,
    ) -> Vec<ReadFlags> {
        let mut changed: Vec<ReadFlags> = Vec::new();
        loop {
            let slice = self.store().changed_flags(account(), mailbox, from).await;
            let slice = slice.expect("read");
            changed.extend(slice.rows.iter().map(ReadFlags::from));
            match slice.rows.last() {
                Some(last) if slice.has_more => from = last.into(),
                _ => return changed,
            }
        }
    }

    /// All the mail, by the ids of the Mailboxes.
    pub(crate) async fn mail(&self) -> BTreeMap<MailboxId, ReadMailbox> {
        let store = self.store();
        let mut mail = BTreeMap::new();
        let mut all_items = Asked::default();
        for item in StatusItem::ALL {
            all_items.add(*item);
        }
        for listed in store.mailboxes(account()).await.expect("read") {
            let id = listed.id;
            let status = store.mailbox_status(account(), MailboxKey::Id(id), all_items);
            let (mailbox, counts) = status.await.expect("read").expect("there");
            assert_eq!(mailbox, listed);
            let count = |item| counts.of(item).expect("asked for");
            let members = self.members(id).await;
            // The two reads of a resynchronization say the same as the state.
            let start = ChangePosition::after_modseq(0);
            let mut changed = self.changed(id, start).await;
            assert!(changed.is_sorted_by_key(|flags| (flags.modseq, flags.uid)));
            changed.sort_by_key(|flags| flags.uid);
            let expected: Vec<_> = members.iter().map(ReadFlags::from).collect();
            assert_eq!(changed, expected);
            let vanished = store.vanished(account(), id, start).await.expect("read");
            let read = ReadMailbox {
                mailbox,
                messages: count(StatusItem::Messages),
                unseen: count(StatusItem::Unseen),
                deleted: count(StatusItem::Deleted),
                members,
                vanished,
            };
            mail.insert(id, read);
        }
        mail
    }

    /// The rows of `sql`, as text.
    pub(crate) async fn rows(&self, sql: impl Into<String>) -> Vec<Vec<String>> {
        let sql = sql.into();
        self.store()
            .read(database(), move |connection| {
                let mut statement = connection.prepare(&sql)?;
                let columns = statement.column_count();
                statement
                    .raw_query()
                    .mapped(|row| {
                        (0..columns)
                            .map(|index| {
                                Ok(match row.get::<_, rusqlite::types::Value>(index)? {
                                    rusqlite::types::Value::Text(text) => text,
                                    rusqlite::types::Value::Integer(number) => number.to_string(),
                                    other => format!("{other:?}"),
                                })
                            })
                            .collect()
                    })
                    .collect()
            })
            .await
            .expect("read")
    }

    /// What must hold of any account: each message is somewhere, each thread
    /// has a message, nothing names what is gone, the bytes counted are those
    /// there are.
    pub(crate) async fn check(&self) {
        for (sql, expected) in [
            ("SELECT * FROM pragma_integrity_check", vec![vec!["ok"]]),
            ("SELECT * FROM pragma_foreign_key_check", vec![]),
            (
                "SELECT id FROM messages WHERE id NOT IN (SELECT message_id FROM memberships)",
                vec![],
            ),
            (
                "SELECT id FROM threads WHERE id NOT IN (SELECT thread_id FROM messages)",
                vec![],
            ),
            (
                "SELECT bytes FROM mail_usage
                 WHERE bytes <> (SELECT coalesce(sum(size), 0) FROM messages)",
                vec![],
            ),
        ] {
            assert_eq!(self.rows(sql).await, expected, "{sql}");
        }
    }

    /// The op log replayed onto an empty store gives the same rows.
    pub(crate) async fn assert_replays(&self, label: &str) {
        let lifecycle = LifecycleRegistry::builder(&registry())
            .build()
            .expect("lifecycle");
        let recorded = self.store().recorded_oplog(database()).await.expect("read");
        let replayed = Site::open_empty(label).await;
        replayed
            .store()
            .replay(database(), recorded)
            .await
            .expect("replayed");
        let dump = async |site: &Site| site.store().logical_dump(database(), &lifecycle).await;
        assert_eq!(
            dump(&replayed).await.expect("dump"),
            dump(self).await.expect("dump")
        );
    }
}

#[track_caller]
pub(crate) fn refusal(error: StoreError) -> MailboxError {
    match error {
        StoreError::OpFailed {
            source: crate::OpFailure::Prepare(source),
            ..
        } => *source.downcast().expect("an error of the family"),
        other => panic!("another failure: {other}"),
    }
}

/// What a message says of itself: its Message-ID, its subject and what it
/// answers.
pub(crate) fn metadata(message_id: &str, subject: &str, answers: Option<&str>) -> MessageMetadata {
    MessageMetadata::fit(MessageFields {
        message_id: Some(message_id.to_owned()),
        base_subject: subject.to_owned(),
        details: MessageDetails {
            in_reply_to: answers.map(str::to_owned).into_iter().collect(),
            ..MessageDetails::default()
        },
    })
}

pub(crate) fn named(name: &str) -> MailboxName {
    MailboxName::parse(name).expect("a name")
}

pub(crate) fn keywords_of(keywords: &[&str]) -> BTreeSet<Keyword> {
    let parse = |keyword: &&str| Keyword::parse(keyword).expect("a keyword");
    keywords.iter().map(parse).collect()
}
