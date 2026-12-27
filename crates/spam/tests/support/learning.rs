//! A store whose accounts have judged mail, and the learner that reads what they do
//! with it.

#![allow(
    dead_code,
    reason = "each test binary includes this module and uses part of it"
)]

#[path = "draws.rs"]
mod draws;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use draws::Rng;
use tabellarius_pim::{AddressKey, PimFamily, PimOp, Recipient};
use tabellarius_spam::learning::{Counted, Learner, LearningError, Reading, SPAM_LEARNER};
use tabellarius_spam::metric::SPAM_METRIC;
use tabellarius_spam::{
    AlignedBy, AuthorProof, Borrowed, Decision, Facts, JudgedLayer, Lender, Score, SpamFamily,
    Standing, TextHash, Thresholds, VerdictRecord,
};
use tabellarius_store::test_families::{create_test_account, test_master_keys};
use tabellarius_store::{
    AddressGroup, Batch, Correspondent, DatabaseName, FlagAction, FlagChange, KeyringFamily,
    Keyword, MailboxFamily, MailboxName, MailboxOp, MailboxRole, MessageDetails, MessageFields,
    MessageMetadata, NewMessage, Registry, SequenceFamily, Store,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId, MessageId};
use tabellarius_types::limits::SPAM_VOTERS_MIN_PERSONAL;
use tabellarius_types::peer::OriginalClient;

/// 2026-12-06T00:00:00Z.
pub const AT: i64 = 1_796_515_200_000;
pub const DAY: i64 = tabellarius_types::clock::DAY_MS;

/// The client every User has here, which no table may name.
pub const CLIENT: &str = "imap; secret-client/1.0";

pub fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

/// What goes wrong when a message is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Panics,
    /// It does not hear that it is to stop, until [`Memory::ends`] says so.
    NeverEnds,
}

/// Lends all that is asked for, or nothing.
#[derive(Clone, Default)]
pub struct Memory {
    pub is_short: Arc<AtomicBool>,
    /// Those of the next messages, in the order they are read.
    pub faults: Arc<Mutex<VecDeque<Fault>>>,
    /// That of the message whose turn it is.
    fault: Arc<Mutex<Option<Fault>>>,
    /// How many readings do not end.
    pub endless: Arc<AtomicUsize>,
    pub ends: Arc<AtomicBool>,
    /// How many messages have their turn.
    pub turns: Arc<AtomicUsize>,
}

/// The turn of one message.
pub struct Turn(Arc<AtomicUsize>);

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The memory for one message.
struct Lent(Memory, Option<Fault>);

impl Lender for Lent {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        match self.1 {
            None => {}
            Some(Fault::Panics) => panic!("the fault of the test"),
            Some(Fault::NeverEnds) => {
                self.0.endless.fetch_add(1, Ordering::Relaxed);
                while !self.0.ends.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                self.0.endless.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.0.lend(bytes)
    }
}

impl Lender for Memory {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        (!self.is_short.load(Ordering::Relaxed)).then(|| Borrowed::new(()))
    }
}

impl Reading for Memory {
    type Turn = Turn;

    async fn turn(&self, _: usize) -> Option<Turn> {
        let next = self.faults.lock().expect("faults").pop_front();
        *self.fault.lock().expect("a fault") = next;
        self.turns.fetch_add(1, Ordering::Relaxed);
        Some(Turn(Arc::clone(&self.turns)))
    }

    fn lender(&self) -> Arc<dyn Lender> {
        let fault = *self.fault.lock().expect("a fault");
        Arc::new(Lent(self.clone(), fault))
    }
}

pub type Counts = Arc<Mutex<Vec<(Counted, u64)>>>;

/// How the filter judged a message.
#[derive(Clone, Debug)]
pub struct Judged {
    pub decision: Decision,
    pub points: i32,
    pub proof: AuthorProof,
    pub standing: Standing,
    pub text: Option<TextHash>,
}

pub const PROVED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);

impl Judged {
    pub fn inbox() -> Self {
        Self {
            decision: Decision::Inbox,
            points: 0,
            proof: PROVED,
            standing: Standing::NotKnown,
            text: None,
        }
    }

    pub fn junk(points: i32) -> Self {
        Self {
            decision: Decision::Junk,
            points,
            ..Self::inbox()
        }
    }

    pub fn proof(self, proof: AuthorProof) -> Self {
        Self { proof, ..self }
    }

    pub fn text(self, text: TextHash) -> Self {
        Self {
            text: Some(text),
            ..self
        }
    }

    pub fn record(&self) -> VerdictRecord {
        let score = Score::points(self.points);
        VerdictRecord {
            score,
            thresholds: Thresholds::default(),
            decision: self.decision,
            withheld: None,
            is_protected: false,
            layers: vec![JudgedLayer {
                name: "content".to_owned(),
                not_evaluated: None,
                score,
            }],
            signals: Vec::new(),
            signals_left_out: 0,
            withheld_deferral: false,
            authentication: Vec::new(),
            standing: Some(self.standing),
            facts: match self.text {
                Some(text) => Facts::new().of_text(text),
                None => Facts::new(),
            },
            author_proof: self.proof,
        }
    }
}

pub struct Site {
    pub root: PathBuf,
    pub clock: Arc<ManualClock>,
    pub memory: Memory,
    pub counts: Counts,
    /// How many accounts must agree on a text.
    pub voters: Arc<AtomicUsize>,
    /// Who gives the commands, when that is not the account.
    pub commands_by: Mutex<Option<Principal>>,
    store: Option<Arc<Store>>,
}

impl Drop for Site {
    fn drop(&mut self) {
        drop(self.store.take());
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn registry() -> Registry {
    Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<MailboxFamily>()
        .family::<SpamFamily>()
        .family::<PimFamily>()
        .consumer(SPAM_LEARNER)
        .consumer(SPAM_METRIC)
        .build()
        .expect("registry")
}

/// What an account learned: each message with its label and source, and when.
pub type Examples = BTreeMap<u64, (String, String, i64)>;
/// What the accounts say: account, message, kind, label and when.
pub type Votes = BTreeSet<(u64, u64, String, String, i64)>;

impl Site {
    pub async fn open(label: &str, accounts: u64) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "tabellarius-learner-{label}-{}-{number}",
            std::process::id()
        );
        let root = std::env::temp_dir().join(name);
        std::fs::create_dir_all(root.join("data")).expect("created");
        let site = Self::at(root).await;
        for number in 1..=accounts {
            site.create(account(number)).await;
        }
        site
    }

    /// The site whose files are under `root`, or a new one there.
    pub async fn at(root: PathBuf) -> Self {
        let mut site = Self {
            root,
            clock: Arc::new(ManualClock::new(AT)),
            memory: Memory::default(),
            counts: Counts::default(),
            voters: Arc::new(AtomicUsize::new(SPAM_VOTERS_MIN_PERSONAL)),
            commands_by: Mutex::default(),
            store: None,
        };
        site.start().await;
        site
    }

    /// Closes the store. The files stay until the site is dropped. The work of a turn
    /// that was stopped may hold it for one more hash, as at the stop of a server.
    pub async fn stop(&mut self) {
        let mut shared = self.store.take().expect("open");
        let alone = async {
            loop {
                match Arc::try_unwrap(shared) {
                    Ok(store) => break store,
                    Err(still) => shared = still,
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let store = tokio::time::timeout(Duration::from_secs(10), alone).await;
        let store = store.expect("the last holder");
        store.close().await.expect("closed");
    }

    pub async fn create(&self, account: AccountId) {
        let created = create_test_account(self.store(), account).await;
        created.expect("an account");
        let op = MailboxOp::create_role_mailboxes(1);
        self.act_as(account, Origin::System, op).await;
        for name in ["Projects", "Trash/old", "Spam"] {
            let name = MailboxName::parse(name).expect("a name");
            self.act(account, MailboxOp::create_mailbox(name)).await;
        }
    }

    pub async fn start(&mut self) {
        let keys = test_master_keys(&self.root.join("credentials")).expect("KEK");
        let data = self.root.join("data");
        let clock = Arc::clone(&self.clock);
        let store = Store::open(data, keys, Arc::new(registry()), clock).await;
        self.store = Some(Arc::new(store.expect("opened")));
        // The first time a store writes down is what it measures the next ones from.
        self.elapse(2_000).await;
    }

    pub async fn start_again(&mut self) {
        self.stop().await;
        self.start().await;
    }

    pub fn store(&self) -> &Arc<Store> {
        self.store.as_ref().expect("open")
    }

    pub fn now(&self) -> i64 {
        self.store().wall_time_unix_ms().expect("open")
    }

    /// Lets so many days pass, as a server that runs: a clock that only jumps is not
    /// believed.
    pub async fn let_pass(&self, days: i64) {
        self.elapse(days * DAY).await;
    }

    /// The same with milliseconds.
    pub async fn elapse(&self, ms: i64) {
        self.clock.elapse(Duration::from_millis(ms.cast_unsigned()));
        let maintained = self.store().maintain(&RecordingAlerts::default()).await;
        maintained.expect("maintained");
    }

    pub fn learner(&self) -> Learner<Memory> {
        let counts = Arc::clone(&self.counts);
        let counted = move |what, count| counts.lock().expect("counts").push((what, count));
        let voters = Arc::clone(&self.voters);
        let voters_min = move || voters.load(Ordering::Relaxed);
        let store = Arc::clone(self.store());
        Learner::new(store, self.memory.clone(), voters_min, counted)
    }

    pub fn count(&self, what: Counted) -> u64 {
        let counts = self.counts.lock().expect("counts");
        let of = counts.iter().filter(|(counted, _)| *counted == what);
        of.map(|(_, count)| count).sum()
    }

    pub async fn act(&self, account: AccountId, op: MailboxOp) -> MailboxOp {
        self.act_as(account, Origin::User, op).await
    }

    pub async fn act_as(&self, account: AccountId, origin: Origin, op: MailboxOp) -> MailboxOp {
        let by = *self.commands_by.lock().expect("a principal");
        let actor = Actor::new(by.unwrap_or(Principal::Account(account))).with_client(CLIENT);
        let mut batch = Batch::new(actor, origin, self.now());
        batch.push::<MailboxFamily>(op);
        let committed = self
            .store()
            .submit(DatabaseName::Account(account), batch)
            .await;
        let committed = committed.expect("committed");
        committed.op::<MailboxFamily>(0).expect("the op").clone()
    }

    /// Learns all that every account said, and nothing of a day.
    pub async fn learn(&self) {
        let mut accounts = 1;
        while self.is_there(account(accounts)).await {
            self.learn_from(account(accounts), false)
                .await
                .expect("learned");
            accounts += 1;
        }
    }

    async fn is_there(&self, account: AccountId) -> bool {
        self.store().mailboxes(account).await.is_ok()
    }

    pub async fn learn_from(
        &self,
        account: AccountId,
        is_daily: bool,
    ) -> Result<(), LearningError> {
        let learner = self.learner();
        while learner.step(account, is_daily).await? {}
        learner.list_voted_texts().await
    }

    pub async fn mailbox(&self, account: AccountId, name: &str) -> MailboxId {
        let mailboxes = self.store().mailboxes(account).await.expect("read");
        let role = MailboxRole::ALL
            .into_iter()
            .find(|role| role.as_str() == name);
        let found = mailboxes.iter().find(|mailbox| match role {
            Some(role) => mailbox.role == Some(role),
            None => mailbox.role.is_none() && mailbox.name.as_str() == name,
        });
        found.unwrap_or_else(|| panic!("no Mailbox {name}")).id
    }

    /// Delivers a message of `from` with these words, received now.
    pub async fn deliver(
        &self,
        account: AccountId,
        from: &str,
        words: &str,
        judged: Option<&Judged>,
    ) -> MessageId {
        let mail = format!("From: <{from}>\r\nSubject: {words}\r\n\r\n{words}\r\n");
        let blob = std::io::Cursor::new(mail.into_bytes());
        let blob = self.store().write_account_blob(account, blob).await;
        let details = MessageDetails {
            subject: words.to_owned(),
            from: vec![AddressGroup {
                name: None,
                members: vec![Correspondent {
                    name: None,
                    address: Some(from.to_owned()),
                }],
            }],
            ..MessageDetails::default()
        };
        let message = NewMessage {
            blob: blob.expect("written"),
            received_at_unix_ms: self.now(),
            client: OriginalClient::default(),
            metadata: MessageMetadata::fit(MessageFields {
                message_id: None,
                base_subject: words.to_owned(),
                details,
            }),
            answers: Vec::new(),
        };
        let role = match judged.map(|judged| judged.decision) {
            Some(Decision::Junk) => MailboxRole::Junk,
            _ => MailboxRole::Inbox,
        };
        let verdict = judged.map(|judged| judged.record().to_bytes().expect("encoded"));
        let op = MailboxOp::deliver_message(message, role, verdict);
        match self.act_as(account, Origin::Delivery, op).await {
            MailboxOp::DeliverMessage(op) => op.place().expect("prepared").id,
            other => panic!("{other:?}"),
        }
    }

    pub async fn uid(&self, account: AccountId, mailbox: MailboxId, message: MessageId) -> u32 {
        let members = self
            .store()
            .memberships(account, mailbox, 1..=u32::MAX)
            .await;
        let members = members.expect("read");
        let found = members.iter().find(|member| member.message == message);
        found.expect("it is there").uid
    }

    pub async fn move_to(&self, account: AccountId, message: MessageId, from: &str, to: &str) {
        let (from, to) = (
            self.mailbox(account, from).await,
            self.mailbox(account, to).await,
        );
        let uid = self.uid(account, from, message).await;
        self.act(account, MailboxOp::move_messages(from, to, vec![uid]))
            .await;
    }

    pub async fn copy_to(&self, account: AccountId, message: MessageId, from: &str, to: &str) {
        let (from, to) = (
            self.mailbox(account, from).await,
            self.mailbox(account, to).await,
        );
        let uid = self.uid(account, from, message).await;
        self.act(account, MailboxOp::copy_messages(from, to, vec![uid]))
            .await;
    }

    pub async fn mark(&self, account: AccountId, message: MessageId, of: &str, deleted: bool) {
        self.flag(account, message, of, deleted, &[]).await;
    }

    pub async fn keywords(
        &self,
        account: AccountId,
        message: MessageId,
        of: &str,
        all: &[Keyword],
    ) {
        let (of, change) = (
            self.mailbox(account, of).await,
            all.iter().cloned().collect(),
        );
        let change = FlagChange {
            action: FlagAction::Add,
            keywords: change,
            deleted: false,
        };
        let uid = self.uid(account, of, message).await;
        self.act(account, MailboxOp::change_flags(of, vec![uid], change))
            .await;
    }

    async fn flag(
        &self,
        account: AccountId,
        message: MessageId,
        of: &str,
        is_added: bool,
        keywords: &[Keyword],
    ) {
        let of = self.mailbox(account, of).await;
        let action = match is_added {
            true => FlagAction::Add,
            false => FlagAction::Remove,
        };
        let change = FlagChange {
            action,
            keywords: keywords.iter().cloned().collect(),
            deleted: true,
        };
        let uid = self.uid(account, of, message).await;
        self.act(account, MailboxOp::change_flags(of, vec![uid], change))
            .await;
    }

    pub async fn expunge(&self, account: AccountId, message: MessageId, from: &str) {
        let from = self.mailbox(account, from).await;
        let uid = self.uid(account, from, message).await;
        self.act(account, MailboxOp::expunge(from, vec![uid])).await;
    }

    /// Has the User write to `address`.
    pub async fn write_to(&self, account: AccountId, address: &str) {
        let recipient = Recipient::new(address, None).expect("an address");
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::User, self.now());
        for op in PimOp::record([recipient]) {
            batch.push::<PimFamily>(op);
        }
        tabellarius_pim::carry(&mut batch);
        let committed = self
            .store()
            .submit(DatabaseName::Account(account), batch)
            .await;
        committed.expect("committed");
    }

    pub async fn knows(&self, account: AccountId, address: &str) -> bool {
        let key = AddressKey::of(address).expect("an address");
        let known = tabellarius_pim::is_known(self.store(), account, key).await;
        known.expect("read")
    }

    pub async fn examples(&self, account: AccountId) -> Examples {
        let read = self.store().read(DatabaseName::Account(account), |of| {
            let mut rows =
                of.prepare("SELECT message_id, label, source, learned_at FROM spam_examples")?;
            let rows = rows.query_map([], |row| {
                let message: i64 = row.get(0)?;
                Ok((
                    message.cast_unsigned(),
                    (row.get(1)?, row.get(2)?, row.get(3)?),
                ))
            })?;
            rows.collect()
        });
        read.await.expect("read")
    }

    /// Each example with its label alone, for a test about few.
    pub async fn labels(&self, account: AccountId) -> BTreeMap<u64, String> {
        let examples = self.examples(account).await.into_iter();
        examples.map(|(message, row)| (message, row.0)).collect()
    }

    pub async fn votes(&self) -> Votes {
        let read = self.store().read(DatabaseName::Global, |of| {
            let mut rows =
                of.prepare("SELECT account_id, message_id, kind, label, voted_at FROM spam_votes")?;
            let rows = rows.query_map([], |row| {
                let (account, message): (i64, i64) = (row.get(0)?, row.get(1)?);
                Ok((
                    account.cast_unsigned(),
                    message.cast_unsigned(),
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?;
            rows.collect()
        });
        read.await.expect("read")
    }

    /// The counts of the tokens are those of the examples there are.
    pub async fn check_counts(&self, account: AccountId) {
        let read = self.store().read(DatabaseName::Account(account), |of| {
            let mut counts: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
            let mut rows = of.prepare("SELECT label, tokens FROM spam_examples")?;
            let mut rows = rows.query([])?;
            while let Some(row) = rows.next()? {
                let is_spam = row.get::<_, String>(0)? == "spam";
                let tokens: Vec<u8> = row.get(1)?;
                assert!(!tokens.is_empty(), "an example without its words");
                for token in tokens.chunks(5) {
                    let token = token
                        .iter()
                        .fold(0, |all, &byte| all << 8 | i64::from(byte));
                    let count = counts.entry(token).or_default();
                    count.0 += i64::from(is_spam);
                    count.1 += i64::from(!is_spam);
                }
            }
            let mut rows = of.prepare("SELECT token, spam, wanted FROM spam_tokens")?;
            let rows = rows.query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))?;
            let there = rows.collect::<Result<BTreeMap<i64, (i64, i64)>, _>>()?;
            assert_eq!(there, counts);
            Ok(())
        });
        read.await.expect("read");
    }
}

/// The number of a message, as the tables have it.
pub fn id(message: MessageId) -> u64 {
    message.allocated().get()
}

/// A message of nobody in particular for `user`.
pub async fn one(site: &Site, user: AccountId, judged: &Judged) -> MessageId {
    let from = "sender@example.net";
    site.deliver(user, from, "cheap watches today", Some(judged))
        .await
}
