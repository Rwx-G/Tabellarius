//! The stores the sessions of the tests read: one that has no account, and
//! those with the mail of a few.

#![allow(dead_code, reason = "each test binary uses what it needs of it")]

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

use tabellarius_delivery::read_message;
use tabellarius_directory::{Directory, DirectoryFamily};
use tabellarius_search::{IndexedText, SearchFamily, carry, is_carrier};
use tabellarius_store::test_families::{create_test_account, test_master_keys};
use tabellarius_store::{
    AppendedMessage, Batch, Committed, DatabaseName, FlagAction, FlagChange, KeyringFamily,
    Keyword, MailboxFamily, MailboxKey, MailboxName, MailboxOp, MessageDetails, MessageFields,
    MessageMetadata, MessageText, NewMessage, Registry, SequenceFamily, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, SystemClock};

/// When every message arrived: 2026-12-06.
pub const AT: i64 = 1_796_515_200_000;

pub fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("a number"))
}

pub fn named(name: &str) -> MailboxName {
    MailboxName::parse(name).expect("a name")
}

/// A store, and the directory of its accounts.
pub type Kept = (Arc<Store>, Arc<Directory>);

/// The directory of a store that has the accounts `numbers`.
async fn directory(store: &Store, numbers: &[u64]) -> Arc<Directory> {
    let mut sql = "INSERT INTO domains VALUES (1, 'example.org');".to_owned();
    for number in numbers {
        sql +=
            &format!("INSERT INTO accounts VALUES ({number}, 1, 'user{number}', 0, NULL, NULL);");
    }
    let filled = store.tamper(DatabaseName::Global, sql).await;
    filled.expect("filled");
    let mail_host = DomainName::parse("mail.example.com").expect("a name");
    let server = HostSet::new(mail_host).expect("short enough");
    let directory = Directory::load(server, Vec::new(), store).await;
    Arc::new(directory.expect("loaded"))
}

async fn open(root: &std::path::Path, clock: Arc<dyn Clock>) -> Arc<Store> {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .family::<SearchFamily>()
        .build()
        .expect("families");
    let data = root.join("data");
    std::fs::create_dir_all(&data).expect("created");
    let keys = test_master_keys(&root.join("credentials")).expect("the test KEK");
    let store = Store::open(data, keys, Arc::new(registry), clock).await;
    Arc::new(store.expect("opened"))
}

fn new_root() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("tabellarius-imap-mail-{}-{number}", std::process::id());
    std::env::temp_dir().join(name)
}

/// A store without an account, the same for a whole process: no session of
/// one reads or changes anything in it.
pub fn empty_store() -> Kept {
    static STORE: OnceLock<Kept> = OnceLock::new();
    let open = || {
        // The test that asks runs in a runtime of its own.
        let opening = std::thread::spawn(|| {
            let root = new_root();
            let runtime = tokio::runtime::Builder::new_current_thread().build();
            let kept = runtime.expect("a runtime").block_on(async {
                let store = open(&root, Arc::new(SystemClock)).await;
                let directory = directory(&store, &[]).await;
                (store, directory)
            });
            // Nobody is left to do it at the end. The files stay with whoever
            // has them open.
            std::fs::remove_dir_all(&root).expect("removed");
            kept
        });
        opening.join().expect("opened")
    };
    STORE.get_or_init(open).clone()
}

/// Puts `count` messages in a Mailbox of `store` without any, by hand: the ops
/// would take minutes.
pub async fn fill(store: &Store, account: AccountId, mailbox: &str, count: u64) {
    /// The version of stored [`MessageDetails`] and their fields, each of which
    /// is a zero when it is empty.
    const DETAILS: usize = 1 + 13;
    let found = store.mailbox(account, MailboxKey::Name(named(mailbox)));
    let found = found.await.expect("read").expect("there");
    let mailbox = found.id.allocated();
    // The number in the letters of a blob id.
    let blob =
        ["0a", "1b", "8c", "9d"]
            .iter()
            .fold("printf('%051d', i)".to_owned(), |text, pair| {
                let (digit, letter) = pair.split_at(1);
                format!("replace({text}, '{digit}', '{letter}')")
            });
    let sql = format!(
        "CREATE TEMP TABLE numbers AS
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})
             SELECT i FROM n;
         INSERT INTO threads SELECT i FROM numbers;
         INSERT INTO messages (id, thread_id, blob_id, size, received_at, base_subject, details)
             SELECT i, i, {blob} || 'a', 10, {AT} + i, '', zeroblob({DETAILS}) FROM numbers;
         INSERT INTO memberships SELECT {mailbox}, i, i, 1, {AT} + i, 0 FROM numbers;
         UPDATE mailboxes SET uid_next = {count} + 1 WHERE id = {mailbox};
         DROP TABLE numbers;"
    );
    let database = DatabaseName::Account(account);
    store.tamper(database, sql).await.expect("filled");
}

/// A store whose accounts have their Mailboxes.
pub struct MailStore {
    root: PathBuf,
    pub store: Arc<Store>,
    pub directory: Arc<Directory>,
}

impl Drop for MailStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl MailStore {
    /// With the accounts `numbers`.
    pub async fn open(numbers: &[u64]) -> Self {
        Self::with_clock(numbers, Arc::new(SystemClock)).await
    }

    /// The same, on the time of `clock`.
    pub async fn with_clock(numbers: &[u64], clock: Arc<dyn Clock>) -> Self {
        let root = new_root();
        let store = open(&root, clock).await;
        let directory = directory(&store, numbers).await;
        let site = Self {
            root,
            store,
            directory,
        };
        for number in numbers {
            let account = account(*number);
            create_test_account(&site.store, account)
                .await
                .expect("created");
            site.act(account, [MailboxOp::create_role_mailboxes(1)])
                .await;
        }
        site
    }

    pub fn kept(&self) -> Kept {
        (Arc::clone(&self.store), Arc::clone(&self.directory))
    }

    pub async fn try_to(
        &self,
        account: AccountId,
        ops: impl IntoIterator<Item = MailboxOp>,
    ) -> Result<Committed, StoreError> {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::User, AT);
        let mut texts = Vec::new();
        let mut changes_index = false;
        for op in ops {
            if matches!(op, MailboxOp::AppendMessage(_)) {
                let nothing = IndexedText::of(&tabellarius_mime::read(b""), b"");
                texts.push(Arc::new(nothing));
            }
            changes_index |= is_carrier(&op);
            batch.push::<MailboxFamily>(op);
        }
        if changes_index {
            carry(&mut batch, AT, texts);
        }
        let database = DatabaseName::Account(account);
        self.store.submit(database, batch).await
    }

    pub async fn act(&self, account: AccountId, ops: impl IntoIterator<Item = MailboxOp>) {
        self.try_to(account, ops).await.expect("committed");
    }

    pub async fn mailbox(&self, account: AccountId, name: &str) -> MailboxId {
        let key = MailboxKey::Name(named(name));
        let found = self.store.mailbox(account, key).await.expect("read");
        found.unwrap_or_else(|| panic!("no {name}")).id
    }

    /// Puts messages of ten bytes in `mailbox`, each with its keywords.
    pub async fn append(&self, account: AccountId, mailbox: &str, messages: &[&[&str]]) {
        let mailbox = self.mailbox(account, mailbox).await;
        let bytes = std::io::Cursor::new(vec![b'x'; 10]);
        let blob = self.store.write_account_blob(account, bytes).await;
        let blob = blob.expect("written");
        let ops = messages.iter().map(|keywords| {
            MailboxOp::append_message(AppendedMessage {
                mailbox,
                message: NewMessage {
                    blob,
                    received_at_unix_ms: AT,
                    client: OriginalClient::default(),
                    metadata: MessageMetadata::fit(MessageFields {
                        message_id: None,
                        base_subject: String::new(),
                        details: Default::default(),
                    }),
                    answers: Vec::new(),
                },
                keywords: keywords.iter().map(|word| keyword(word)).collect(),
                deleted: false,
            })
        });
        self.act(account, ops.collect::<Vec<_>>()).await;
    }

    /// Puts the message of `bytes` in `mailbox`, with the row a delivery gives
    /// it, changed by `edit`.
    pub async fn deliver(
        &self,
        account: AccountId,
        mailbox: &str,
        bytes: &[u8],
        edit: impl FnOnce(&mut MessageDetails),
    ) {
        let MessageText {
            message_id,
            mut details,
        } = read_message(bytes);
        edit(&mut details);
        let fields = MessageFields {
            message_id,
            base_subject: String::new(),
            details,
        };
        self.append_bytes(account, mailbox, bytes, fields).await;
    }

    async fn append_bytes(
        &self,
        account: AccountId,
        mailbox: &str,
        bytes: &[u8],
        fields: MessageFields,
    ) {
        let blob = std::io::Cursor::new(bytes.to_vec());
        let blob = self.store.write_account_blob(account, blob).await;
        let op = MailboxOp::append_message(AppendedMessage {
            mailbox: self.mailbox(account, mailbox).await,
            message: NewMessage {
                blob: blob.expect("written"),
                received_at_unix_ms: AT,
                client: OriginalClient::default(),
                metadata: MessageMetadata::fit(fields),
                answers: Vec::new(),
            },
            keywords: Default::default(),
            deleted: false,
        });
        self.act(account, [op]).await;
    }

    /// The files of the blobs of `account`.
    pub fn blobs(&self, account: AccountId) -> Vec<PathBuf> {
        let mut folders = vec![self.root.join("data")];
        let mut files = Vec::new();
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).expect("read") {
                let path = entry.expect("read").path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.components().any(|part| part.as_os_str() == "blobs")
                    && path
                        .components()
                        .any(|part| part.as_os_str() == account.to_string().as_str())
                {
                    files.push(path);
                }
            }
        }
        files
    }

    /// Adds `keywords` to messages, or takes them off.
    pub async fn flag(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: &[u32],
        (action, keywords, deleted): (FlagAction, &[&str], bool),
    ) {
        let change = FlagChange {
            action,
            keywords: keywords.iter().map(|word| keyword(word)).collect(),
            deleted,
        };
        let op = MailboxOp::change_flags(mailbox, uids.to_vec(), change);
        self.act(account, [op]).await;
    }

    /// [`fill`] of this store.
    pub async fn fill(&self, account: AccountId, mailbox: &str, count: u64) {
        fill(&self.store, account, mailbox, count).await;
    }

    /// The UIDs of `mailbox` with the flags of each.
    pub async fn flags(&self, account: AccountId, mailbox: MailboxId) -> Vec<(u32, Vec<String>)> {
        let mut all = Vec::new();
        let mut first = 1;
        loop {
            let page = self.store.memberships(account, mailbox, first..=u32::MAX);
            let page = page.await.expect("read");
            let Some(last) = page.last() else {
                return all;
            };
            first = last.uid + 1;
            all.extend(page.into_iter().map(|member| {
                let mut flags: Vec<_> = member
                    .keywords
                    .iter()
                    .map(|keyword| keyword.as_str().to_owned())
                    .chain(member.deleted.then(|| "\\deleted".to_owned()))
                    .collect();
                flags.sort();
                (member.uid, flags)
            }));
        }
    }
}

fn keyword(word: &str) -> Keyword {
    Keyword::parse(word).expect("a keyword")
}
