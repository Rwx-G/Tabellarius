//! What the tests of deliveries share: the store and the directory of a
//! data directory, started as a server starts them.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;

use tabellarius_audit::AuditFamily;
use tabellarius_delivery::FanOut;
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_pim::PimFamily;
use tabellarius_queue::{Envelope, QueueFamily, Recipient};
use tabellarius_search::{SearchFamily, carry};
use tabellarius_spam::SpamFamily;
use tabellarius_spam::learning::SPAM_LEARNER;
use tabellarius_spam::metric::SPAM_METRIC;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    Batch, DatabaseName, DerivedBuild, IntentRegistry, KeyringFamily, MailboxFamily, MailboxOp,
    MailboxRole, OpFamily, Registry, SequenceFamily, Store,
};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId, MessageId};
use tabellarius_types::limits::SENDING_RECIPIENTS_RATE_MAX;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::sending::SendingLimits;

/// A splitmix64 generator: the tests need reproducible draws, not
/// cryptographic ones.
pub struct Rng(pub u64);

#[allow(dead_code, reason = "each test binary uses what it needs of it")]
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// `length` bytes of base64 in lines, different at each call.
    pub fn text(&mut self, length: usize) -> Vec<u8> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const LINE: usize = 78;
        let mut text = Vec::with_capacity(length + LINE);
        while text.len() < length {
            let mut bits = self.next();
            for _ in 0..8 {
                match text.len() % LINE {
                    76 => text.extend_from_slice(b"\r\n"),
                    _ => text.push(ALPHABET[(bits & 63) as usize]),
                }
                bits >>= 6;
            }
        }
        text.truncate(length);
        text
    }
}

#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub fn system() -> Actor {
    Actor::new(Principal::System)
}

#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub fn domain() -> DomainName {
    DomainName::parse("example.org").expect("a name")
}

/// The widest limits an identity can have: what is not about them reaches none.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub fn widest_limits() -> SendingLimits {
    SendingLimits {
        per_minute: SENDING_RECIPIENTS_RATE_MAX,
        per_hour: SENDING_RECIPIENTS_RATE_MAX,
        per_day: SENDING_RECIPIENTS_RATE_MAX,
        ..SendingLimits::default()
    }
}

/// Starts what a server starts of it on the files under `root`.
pub async fn start(root: &Path, clock: Arc<dyn Clock>) -> (Arc<Store>, Directory) {
    start_with_index::<SearchFamily>(root, clock).await
}

/// The same with `Index` as the family of the full-text index.
pub async fn start_with_index<Index: OpFamily>(
    root: &Path,
    clock: Arc<dyn Clock>,
) -> (Arc<Store>, Directory) {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .family::<Index>()
        .family::<QueueFamily>()
        .family::<PimFamily>()
        .family::<SpamFamily>()
        .consumer(SPAM_LEARNER)
        .consumer(SPAM_METRIC)
        .build()
        .expect("registry");
    let intents = IntentRegistry::builder()
        .handler(CreateAccountStore)
        .owned_flow::<FanOut>()
        .build()
        .expect("handlers");
    let data = root.join("data");
    std::fs::create_dir_all(&data).expect("created");
    let store = Store::open_with_intents(
        data,
        test_master_keys(&root.join("credentials")).expect("KEK"),
        Arc::new(registry),
        Arc::new(intents),
        clock,
    )
    .await
    .expect("opened");
    let mail_host = DomainName::parse("mail.example.com").expect("a name");
    let server = HostSet::new(mail_host).expect("short enough");
    let directory = Directory::load(server, Vec::new(), &store)
        .await
        .expect("loaded");
    (Arc::new(store), directory)
}

/// Adds the account `local_part@example.org`, and the domain if it is the
/// first one.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub async fn add_account(
    store: &Arc<Store>,
    directory: &Directory,
    now: i64,
    local_part: &str,
) -> AccountId {
    if directory.snapshot().domains().is_empty() {
        directory
            .create_domain(store, system(), now, domain(), None)
            .await
            .expect("added");
    }
    let address = Address::new(local_part, domain()).expect("an address");
    let created = directory
        .create_account(store, system(), now, address, |_, _| Ok(()))
        .await
        .expect("created");
    assert!(created.store_ready);
    created.id
}

/// What a peer says of a message of `size` bytes to one address.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub fn envelope(size: usize) -> Envelope {
    Envelope {
        peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        hello: "mx.example.net".to_owned(),
        client: OriginalClient {
            address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
            helo: Some("client.example.net".to_owned()),
        },
        received_id: "a2b3c4d5e6f7".to_owned(),
        received: vec!["from mx.example.net".to_owned()],
        size: size as u64,
        sender: None,
        smtputf8: false,
        returned: None,
        id: None,
        recipients: vec![Recipient {
            address: "team@example.org".to_owned(),
            notify: None,
            original: None,
        }],
    }
}

/// Checks what must hold of the mail of any account, and gives how many
/// messages it has: the database passes its checks, every message is in a
/// Mailbox and every thread has a message, every UID a Mailbox gave is there
/// or is known to have gone, the bytes counted are those there are, every
/// message has its bytes, and the full-text index has the messages there are.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub async fn check_mail(store: &Store, account: AccountId) -> usize {
    let messages: Vec<i64> = store
        .read(DatabaseName::Account(account), |connection| {
            for (sql, expected) in [
                ("SELECT * FROM pragma_integrity_check", &["ok"][..]),
                ("SELECT 'broken' FROM pragma_foreign_key_check", &[]),
                (
                    "SELECT 'nowhere' FROM messages
                     WHERE id NOT IN (SELECT message_id FROM memberships)",
                    &[],
                ),
                (
                    "SELECT 'empty' FROM threads
                     WHERE id NOT IN (SELECT thread_id FROM messages)",
                    &[],
                ),
                (
                    "SELECT 'both' FROM memberships JOIN vanished USING (mailbox_id, uid)",
                    &[],
                ),
                (
                    "SELECT name FROM mailboxes WHERE uid_next - 1
                     <> (SELECT count(*) FROM memberships WHERE mailbox_id = id)
                        + (SELECT count(*) FROM vanished WHERE mailbox_id = id)",
                    &[],
                ),
                (
                    "SELECT name FROM mailboxes WHERE highest_modseq
                     < max((SELECT coalesce(max(modseq), 0) FROM memberships WHERE mailbox_id = id),
                           (SELECT coalesce(max(modseq), 0) FROM vanished WHERE mailbox_id = id))",
                    &[],
                ),
            ] {
                let found: Vec<String> = connection
                    .prepare(sql)?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                assert_eq!(found, expected, "{sql}");
            }
            connection
                .prepare("SELECT id FROM messages")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    let mut bytes = 0;
    for &id in &messages {
        let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
        let message = store.message(account, MessageId::from_allocated(id)).await;
        let message = message.expect("read").expect("it is there");
        let body = store.open_account_blob(account, message.blob, Vec::new());
        let (length, body) = body.await.expect("every message has its blob");
        assert_eq!((length, body.len() as u64), (message.size, message.size));
        bytes += length;
    }
    assert_eq!(store.mail_usage(account).await.expect("read"), bytes);
    check_index(store, account, messages.iter().copied().collect()).await;
    messages.len()
}

/// The table under whose name the index is built and carried.
const INDEX: &str = "search_words";

/// Checks that the index has a row for each of `messages`, those a build has
/// still to come to excepted, and none for another, and that FTS5 finds it
/// whole.
async fn check_index(store: &Store, account: AccountId, messages: BTreeSet<i64>) {
    let name = DatabaseName::Account(account);
    let checked = store.tend_derived::<SearchFamily, _>(name, INDEX, |tx| {
        let mut rows = Vec::new();
        for table in ["search_words", "search_parts"] {
            let check =
                format!("INSERT INTO {table} ({table}, rank) VALUES ('integrity-check', 0)");
            tx.execute(&check, [])?;
            let ids = format!("SELECT id FROM {table}_docsize");
            rows.push(tx.query_rows(&ids, [], |row| row.get::<_, i64>(0))?);
        }
        Ok(rows)
    });
    let build = store.derived_build::<SearchFamily>(name, INDEX).await;
    let built_down_to = match build.expect("read") {
        DerivedBuild::Done => i64::MIN,
        DerivedBuild::Waiting { position } => position.unwrap_or(i64::MAX),
    };
    for rows in checked.await.expect("FTS5 finds the index whole") {
        let rows: BTreeSet<i64> = rows.into_iter().collect();
        assert!(rows.is_subset(&messages), "a message is gone and indexed");
        let mut missing = messages.difference(&rows);
        assert!(missing.all(|id| *id < built_down_to), "one is not indexed");
    }
}

/// The Mailbox of `role`.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub async fn mailbox_of(store: &Store, account: AccountId, role: MailboxRole) -> MailboxId {
    let mailboxes = store.mailboxes(account).await.expect("read");
    let found = mailboxes.iter().find(|mailbox| mailbox.role == Some(role));
    found.expect("every account has it").id
}

/// Commits `op` to `account`, as a session of its User does, and gives it as
/// it was prepared.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub async fn change(store: &Store, account: AccountId, now: i64, op: MailboxOp) -> MailboxOp {
    let actor = Actor::new(Principal::Account(account));
    let mut batch = Batch::new(actor, Origin::User, now);
    let destroys = matches!(
        op,
        MailboxOp::RemoveMessages(_) | MailboxOp::DeleteMailbox(_)
    );
    batch.push::<MailboxFamily>(op);
    if destroys {
        carry(&mut batch, now, Vec::new());
    }
    let committed = store.submit(DatabaseName::Account(account), batch).await;
    let committed = committed.expect("committed");
    committed.op::<MailboxFamily>(0).expect("an op").clone()
}
