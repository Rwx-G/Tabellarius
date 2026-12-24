//! A store with one account, whose messages are given as their bytes.

#![allow(
    dead_code,
    reason = "each test binary includes this module and uses part of it"
)]

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_query::Query;
use tabellarius_search::{
    FoundMessage, IndexedText, Known, ReadingTurns, Search, SearchError, SearchFamily,
    SearchMemory, SortBy, ThreadedMessage, carry, is_carrier,
};
use tabellarius_store::test_families::{create_test_account, test_master_keys};
use tabellarius_store::{
    AddressGroup, AppendedMessage, Batch, Correspondent, DatabaseName, FlagAction, FlagChange,
    KeyringFamily, Keyword, MailboxFamily, MailboxKey, MailboxOp, MailboxRole, MessageDetails,
    MessageFields, MessageMetadata, MessagePart, NewMessage, PartContent, PartSource, Registry,
    SentDate, SequenceFamily, Store,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId, MessageId};
use tabellarius_types::peer::OriginalClient;

pub const AT: i64 = 1_796_515_200_000;

/// No bound on the messages that are read nor on the memory of a search.
pub struct Unbounded;

impl ReadingTurns for Unbounded {
    type Turn = ();

    async fn turn(&self, _size: usize) -> Option<()> {
        Some(())
    }
}

impl SearchMemory for Unbounded {
    type Taken = ();

    async fn take(&self, _bytes: u64) -> Option<()> {
        Some(())
    }
}

/// A message that was added.
#[derive(Clone, Copy, Debug)]
pub struct Added {
    pub id: MessageId,
    pub uid: u32,
}

pub struct Site {
    pub root: PathBuf,
    pub clock: Arc<ManualClock>,
    pub account: AccountId,
    pub search: Search,
    store: Option<Store>,
    is_indexed: bool,
}

impl Drop for Site {
    fn drop(&mut self) {
        drop(self.store.take());
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn registry(is_indexed: bool) -> Registry {
    let builder = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<MailboxFamily>();
    let builder = if is_indexed {
        builder.family::<SearchFamily>()
    } else {
        builder
    };
    builder.build().expect("families")
}

fn groups(groups: &[tabellarius_mime::AddressGroup]) -> Vec<AddressGroup> {
    let group = |group: &tabellarius_mime::AddressGroup| AddressGroup {
        name: group.name.clone(),
        members: group
            .mailboxes
            .iter()
            .map(|mailbox| Correspondent {
                name: mailbox.name.clone(),
                address: mailbox.address.clone(),
            })
            .collect(),
    };
    groups.iter().map(group).collect()
}

/// As long as the row of a delivered message has it, for a part that is no
/// file.
fn part(part: &tabellarius_mime::Part) -> MessagePart {
    MessagePart {
        parent: part.parent.map(|parent| parent as u32),
        content: PartContent::Leaf,
        media_type: part.media_type.clone(),
        media_subtype: part.media_subtype.clone(),
        charset: part.charset.clone(),
        encoding: "quoted-printable".to_owned(),
        disposition: None,
        file_name: None,
        content_id: None,
        source: PartSource::Blob,
        header: part.header.start as u64..part.header.end as u64,
        body: part.body.start as u64..part.body.end as u64,
    }
}

/// Conversations as RFC 5256 writes them.
pub fn written_as_text(threads: &[ThreadedMessage]) -> String {
    let mut text = String::new();
    let mut is_below = false;
    for message in threads {
        if is_below {
            text.push(' ');
        }
        text.extend((0..message.opens).map(|_| '('));
        text.push_str(&message.uid.to_string());
        text.extend((0..message.closes).map(|_| ')'));
        is_below = message.closes == 0;
    }
    text
}

impl Site {
    /// An account with its Mailboxes and an index.
    pub async fn open(label: &str) -> Self {
        Self::create(std::env::temp_dir(), label, true).await
    }

    /// The same as a build made it that had no index.
    pub async fn open_without_index(label: &str) -> Self {
        Self::open_without_index_in(std::env::temp_dir(), label).await
    }

    /// The same with its files under `directory`.
    pub async fn open_without_index_in(directory: PathBuf, label: &str) -> Self {
        Self::create(directory, label, false).await
    }

    async fn create(directory: PathBuf, label: &str, is_indexed: bool) -> Self {
        let site = Self::create_bare(directory, label, is_indexed).await;
        site.submit(MailboxOp::create_role_mailboxes(1)).await;
        site
    }

    /// An account with an index and nothing else, for a replay.
    pub async fn open_bare(label: &str) -> Self {
        Self::create_bare(std::env::temp_dir(), label, true).await
    }

    async fn create_bare(directory: PathBuf, label: &str, is_indexed: bool) -> Self {
        let name = format!("tabellarius-{label}-{}", std::process::id());
        let mut site = Self {
            root: directory.join(name),
            clock: Arc::new(ManualClock::new(AT)),
            account: AccountId::from_allocated(NonZeroU64::MIN),
            search: Search::new(),
            store: None,
            is_indexed,
        };
        std::fs::create_dir_all(site.root.join("data")).expect("created");
        site.start().await;
        create_test_account(site.store(), site.account)
            .await
            .expect("created");
        site
    }

    async fn start(&mut self) {
        let keys = test_master_keys(&self.root.join("credentials")).expect("the test KEK");
        let registry = Arc::new(registry(self.is_indexed));
        let clock = Arc::clone(&self.clock);
        let store = Store::open(self.root.join("data"), keys, registry, clock).await;
        self.store = Some(store.expect("opened"));
    }

    /// Closes the store and opens it again with an index.
    pub async fn restart(&mut self) {
        self.close().await;
        self.is_indexed = true;
        self.start().await;
    }

    async fn close(&mut self) {
        let store = self.store.take().expect("open");
        store.close().await.expect("closed");
    }

    /// The same as [`Site::restart`], once the files are moved under the
    /// directory for temporary files.
    pub async fn restart_on_disk(&mut self) {
        self.close().await;
        let name = self.root.file_name().expect("a name");
        let root = std::env::temp_dir().join(name);
        let copied = std::process::Command::new("cp")
            .arg("-r")
            .args([&self.root, &root])
            .status();
        assert!(copied.expect("cp").success());
        std::fs::remove_dir_all(&self.root).expect("removed");
        self.root = root;
        self.is_indexed = true;
        self.start().await;
    }

    pub fn store(&self) -> &Store {
        self.store.as_ref().expect("open")
    }

    pub fn database(&self) -> DatabaseName {
        DatabaseName::Account(self.account)
    }

    /// Commits `op`, which adds no message, with the rows it must carry.
    pub async fn submit(&self, op: MailboxOp) {
        self.submit_all(vec![op], Vec::new()).await;
    }

    /// Commits `ops` in one batch, with the `texts` of the messages they add,
    /// and gives these.
    pub async fn submit_all(
        &self,
        ops: Vec<MailboxOp>,
        texts: Vec<Arc<IndexedText>>,
    ) -> Vec<Added> {
        let now = self.store().wall_time_unix_ms().expect("open");
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::User, now);
        let count = ops.len();
        let changes_messages = ops.iter().any(is_carrier);
        for op in ops {
            batch.push::<MailboxFamily>(op);
        }
        if self.is_indexed && changes_messages {
            carry(&mut batch, now, texts);
        }
        let committed = self.store().submit(self.database(), batch).await;
        let committed = committed.expect("committed");
        (0..count)
            .filter_map(|index| match committed.op::<MailboxFamily>(index) {
                Some(MailboxOp::AppendMessage(op)) => op.place(),
                _ => None,
            })
            .map(|place| Added {
                id: place.id,
                uid: place.uid,
            })
            .collect()
    }

    pub async fn role(&self, role: MailboxRole) -> MailboxId {
        let mailboxes = self.store().mailboxes(self.account).await.expect("read");
        let found = mailboxes.iter().find(|mailbox| mailbox.role == Some(role));
        found.expect("every account has it").id
    }

    pub async fn inbox(&self) -> MailboxId {
        self.role(MailboxRole::Inbox).await
    }

    /// Adds the message `mail` to `mailbox`.
    pub async fn add(&self, mailbox: MailboxId, mail: &str) -> Added {
        self.add_with(mailbox, mail, AT, &[]).await
    }

    /// The same, received at that time and with these keywords.
    pub async fn add_with(
        &self,
        mailbox: MailboxId,
        mail: &str,
        received_at_unix_ms: i64,
        keywords: &[&str],
    ) -> Added {
        let (op, text) = self
            .append_op(mailbox, mail, received_at_unix_ms, keywords)
            .await;
        self.submit_all(vec![op], vec![text]).await[0]
    }

    /// Adds many messages, some at a time.
    pub async fn add_all(&self, mailbox: MailboxId, mails: impl IntoIterator<Item = String>) {
        let mails: Vec<String> = mails.into_iter().collect();
        for mails in mails.chunks(100) {
            let (mut ops, mut texts) = (Vec::new(), Vec::new());
            for mail in mails {
                let (op, text) = self.append_op(mailbox, mail, AT, &[]).await;
                ops.push(op);
                texts.push(text);
            }
            self.submit_all(ops, texts).await;
        }
    }

    /// The op that adds the message `mail`, whose bytes it writes, and the text
    /// it is found by.
    pub async fn append_op(
        &self,
        mailbox: MailboxId,
        mail: &str,
        received_at_unix_ms: i64,
        keywords: &[&str],
    ) -> (MailboxOp, Arc<IndexedText>) {
        let bytes = mail.as_bytes().to_vec();
        let blob = std::io::Cursor::new(bytes.clone());
        let blob = self.store().write_account_blob(self.account, blob).await;
        let message = tabellarius_mime::read(&bytes);
        let mut answers = message.references.clone();
        answers.reverse();
        answers.extend(message.in_reply_to.iter().rev().cloned());
        let details = MessageDetails {
            subject: message.subject.clone(),
            from: groups(&message.from),
            to: groups(&message.to),
            cc: groups(&message.cc),
            in_reply_to: message.in_reply_to.clone(),
            // As long as the real one: the tests look for the words of a message
            // in the pages of the index, and nowhere else.
            preview: "-".repeat(message.preview.len()),
            parts: message.parts.iter().map(part).collect(),
            sent: message.date.map(|date| SentDate {
                unix_seconds: date.timestamp,
                offset_minutes: date.offset_minutes,
            }),
            ..MessageDetails::default()
        };
        let op = MailboxOp::append_message(AppendedMessage {
            mailbox,
            message: NewMessage {
                blob: blob.expect("written"),
                received_at_unix_ms,
                client: OriginalClient::default(),
                metadata: MessageMetadata::fit(MessageFields {
                    message_id: message.message_id.clone(),
                    base_subject: message.base_subject.clone(),
                    details,
                }),
                answers,
            },
            keywords: keywords
                .iter()
                .map(|keyword| Keyword::parse(keyword).expect("a keyword"))
                .collect(),
            deleted: false,
        });
        (op, Arc::new(IndexedText::of(&message, &bytes)))
    }

    pub async fn mark_deleted(&self, mailbox: MailboxId, uids: Vec<u32>) {
        let change = FlagChange {
            action: FlagAction::Add,
            keywords: std::collections::BTreeSet::new(),
            deleted: true,
        };
        self.submit(MailboxOp::change_flags(mailbox, uids, change))
            .await;
    }

    /// Destroys messages of Trash.
    pub async fn destroy(&self, uids: Vec<u32>) {
        let trash = self.role(MailboxRole::Trash).await;
        self.submit(MailboxOp::remove_messages(trash, uids)).await;
    }

    pub async fn try_find(
        &self,
        mailbox: MailboxId,
        query: Query,
    ) -> Result<Vec<u32>, SearchError> {
        let found = self
            .search
            .find(self.store(), &Unbounded, self.account, mailbox, query);
        Ok(found.await?.into_iter().map(|uid| uid.get()).collect())
    }

    pub async fn find(&self, mailbox: MailboxId, query: Query) -> Vec<u32> {
        self.try_find(mailbox, query).await.expect("an answer")
    }

    pub async fn find_with_modseqs(&self, mailbox: MailboxId, query: Query) -> Vec<FoundMessage> {
        let found =
            self.search
                .find_with_modseqs(self.store(), &Unbounded, self.account, mailbox, query);
        found.await.expect("an answer")
    }

    /// The MODSEQ of a Mailbox now.
    pub async fn modseq(&self, mailbox: MailboxId) -> u64 {
        let key = MailboxKey::Id(mailbox);
        let read = self.store().mailbox(self.account, key).await;
        read.expect("read").expect("there").highest_modseq
    }

    pub async fn sort(&self, mailbox: MailboxId, query: Query, by: &[SortBy]) -> Vec<u32> {
        self.sort_known(Known::all_of(mailbox), query, by).await
    }

    /// Whatever is sorted, the MODSEQ told with it is the highest of those a
    /// search finds of the same messages.
    pub async fn sort_known(&self, known: Known, query: Query, by: &[SortBy]) -> Vec<u32> {
        let (store, account) = (self.store(), self.account);
        let found = self.find_with_modseqs(known.mailbox, query.clone()).await;
        let highest = found
            .iter()
            .filter(|found| found.uid() <= known.last)
            .map(FoundMessage::modseq)
            .max();
        let with_modseq =
            self.search
                .sort_with_modseq(store, &Unbounded, account, known, query.clone(), by);
        let with_modseq = with_modseq.await.expect("an answer").into_answer();
        assert_eq!(with_modseq.modseq, highest);
        let sorted = self
            .search
            .sort(store, &Unbounded, account, known, query, by);
        let sorted = sorted.await.expect("an answer").into_answer();
        assert_eq!(sorted, with_modseq.uids);
        assert_eq!(sorted.capacity(), sorted.len());
        sorted.into_iter().map(|uid| uid.get()).collect()
    }

    pub async fn thread(&self, mailbox: MailboxId, query: Query) -> String {
        self.thread_known(Known::all_of(mailbox), query).await
    }

    pub async fn thread_known(&self, known: Known, query: Query) -> String {
        let threads = self
            .search
            .thread(self.store(), &Unbounded, self.account, known, query);
        written_as_text(&threads.await.expect("an answer"))
    }

    /// Has FTS5 check both tables, and checks that each message is in both
    /// once, and nothing else.
    pub async fn check_index(&self) {
        self.store()
            .tend_derived::<SearchFamily, _>(self.database(), "search_words", |tx| {
                for index in ["search_words", "search_parts"] {
                    tx.execute(
                        &format!(
                            "INSERT INTO {index} ({index}, rank) VALUES ('integrity-check', 0)"
                        ),
                        [],
                    )?;
                }
                Ok(())
            })
            .await
            .expect("FTS5 finds both tables whole");
        let read = |sql: &'static str| {
            self.store().read(self.database(), move |connection| {
                connection
                    .prepare(sql)?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<Vec<i64>, _>>()
            })
        };
        let messages = read("SELECT id FROM messages ORDER BY id").await;
        let messages = messages.expect("read");
        for sql in [
            "SELECT id FROM search_words_docsize ORDER BY id",
            "SELECT id FROM search_parts_docsize ORDER BY id",
        ] {
            assert_eq!(read(sql).await.expect("read"), messages, "{sql}");
        }
    }

    /// Whether a page of the database holds `text`, the free pages included.
    pub async fn has_on_a_page(&self, text: &'static str) -> bool {
        self.pages_with(text).await > 0
    }

    /// How many pages of the database hold `text`.
    pub async fn pages_with(&self, text: &'static str) -> usize {
        let mut found = 0;
        self.store()
            .read(self.database(), move |connection| {
                let mut pages = connection.prepare("SELECT data FROM sqlite_dbpage")?;
                let mut pages = pages.query([])?;
                while let Some(page) = pages.next()? {
                    let page: Vec<u8> = page.get(0)?;
                    if page
                        .windows(text.len())
                        .any(|bytes| bytes == text.as_bytes())
                    {
                        found += 1;
                    }
                }
                Ok(found)
            })
            .await
            .expect("read")
    }
}
