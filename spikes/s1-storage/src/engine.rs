//! The two engines behind one switch, and the workload helpers every stage
//! shares (account creation, bulk append, mixed writes).

use std::path::Path;
use std::sync::LazyLock;

use crate::model::{Intent, R, Store};
use crate::redbtan::RedbTantivy;
use crate::sqlite::SqliteStore;
use crate::workload::{self, Corpus, Rng};

pub static CORPUS: LazyLock<Corpus> = LazyLock::new(Corpus::new);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Engine {
    Sqlite,
    RedbTantivy,
}

impl Engine {
    pub const ALL: [Engine; 2] = [Engine::Sqlite, Engine::RedbTantivy];

    pub fn name(self) -> &'static str {
        match self {
            Engine::Sqlite => "sqlite",
            Engine::RedbTantivy => "redb-tantivy",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|engine| engine.name() == text)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// No cipher: the controls of the sentinel stage only.
    pub plain: bool,
    /// SQLite `synchronous`: `FULL` except in the power-loss negative
    /// control, where `OFF` also makes redb commit with `Durability::None`.
    pub synchronous: &'static str,
    /// redb quick-repair commits (allocator state saved at each commit).
    pub quick_repair: bool,
}

impl Options {
    pub const DEFAULT: Options = Options {
        plain: false,
        synchronous: "FULL",
        quick_repair: false,
    };
}

pub fn open(engine: Engine, directory: &Path, account: u32, options: Options) -> R<Box<dyn Store>> {
    Ok(match engine {
        Engine::Sqlite => Box::new(SqliteStore::open(
            directory,
            account,
            options.plain,
            options.synchronous,
            &CORPUS,
        )?),
        Engine::RedbTantivy => {
            let store = RedbTantivy::open(
                directory,
                account,
                options.plain,
                options.quick_repair,
                &CORPUS,
            )?;
            if options.synchronous == "OFF" {
                Box::new(store.without_durability())
            } else {
                Box::new(store)
            }
        }
    })
}

pub fn create_mailboxes(store: &mut dyn Store) -> R<u64> {
    let intents: Vec<Intent> = workload::MAILBOXES
        .iter()
        .map(|name| Intent::CreateMailbox {
            name: (*name).to_owned(),
        })
        .collect();
    store.submit(&intents)
}

/// The append intent of generated message `number` of `account`, with its
/// derived text.
pub fn append_intent(account: u32, number: u32) -> Intent {
    let (message, mailbox) = CORPUS.message(account, number);
    let text = CORPUS.body_text(message.blob);
    Intent::Append {
        mailbox,
        message,
        text,
    }
}

/// Appends generated messages `first..end` of `account` in batches.
pub fn append_range(
    store: &mut dyn Store,
    account: u32,
    first: u32,
    end: u32,
    batch: u32,
) -> R<u64> {
    let mut seq = 0;
    let mut number = first;
    while number < end {
        let stop = (number + batch).min(end);
        let intents: Vec<Intent> = (number..stop).map(|n| append_intent(account, n)).collect();
        seq = store.submit(&intents)?;
        number = stop;
    }
    Ok(seq)
}

/// A mixed submission on a store that holds `messages` messages: a few
/// appends (numbered from `next_number`), keyword changes, a copy and an
/// expunge, as a client session produces. Returns the intents and how many
/// appends they carry.
pub fn mixed_batch(
    rng: &mut Rng,
    account: u32,
    next_number: u32,
    messages: u64,
) -> (Vec<Intent>, u32) {
    let mut intents = Vec::new();
    let appends = 1 + rng.below(3) as u32;
    for offset in 0..appends {
        intents.push(append_intent(account, next_number + offset));
    }
    let known = messages.max(1);
    for _ in 0..1 + rng.below(3) {
        intents.push(Intent::SetKeywords {
            message: 1 + rng.below(known),
            keywords: rng.below(32) as u32,
        });
    }
    if rng.below(3) == 0 {
        intents.push(Intent::Copy {
            message: 1 + rng.below(known),
            mailbox: workload::FIRST_FOLDER + rng.below(5) as u32,
        });
    }
    if rng.below(3) == 0 {
        intents.push(Intent::RemoveFrom {
            mailbox: workload::INBOX,
            uid: 1 + rng.below(known) as u32,
        });
    }
    (intents, appends)
}

/// The activity after a bulk load that gives incremental resync something
/// to return: keyword changes (one per ten messages), copies and expunges,
/// in batches of 50.
pub fn tail_activity(store: &mut dyn Store, account: u32, messages: u32) -> R<u64> {
    let mut rng = Rng::new(workload::mix(u64::from(account)) ^ 0x7461_696c);
    let operations = messages / 10;
    let mut seq = 0;
    let mut done = 0;
    while done < operations {
        let mut intents = Vec::with_capacity(50);
        for _ in 0..50.min(operations - done) {
            let message = 1 + rng.below(u64::from(messages));
            intents.push(match rng.below(10) {
                0 => Intent::Copy {
                    message,
                    mailbox: workload::FIRST_FOLDER + rng.below(5) as u32,
                },
                1 => Intent::RemoveFrom {
                    mailbox: workload::INBOX,
                    uid: 1 + rng.below(u64::from(messages)) as u32,
                },
                _ => Intent::SetKeywords {
                    message,
                    keywords: rng.below(32) as u32,
                },
            });
            done += 1;
        }
        seq = store.submit(&intents)?;
    }
    Ok(seq)
}

/// Creates the mailboxes, appends `messages` messages in batches of `batch`
/// and runs the tail activity: one reference account.
pub fn build_account(store: &mut dyn Store, account: u32, messages: u32, batch: u32) -> R<u64> {
    create_mailboxes(store)?;
    append_range(store, account, 0, messages, batch)?;
    tail_activity(store, account, messages)
}
