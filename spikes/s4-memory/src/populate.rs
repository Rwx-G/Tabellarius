//! The reference load, built by the S1 workload generator on the S1 engine
//! (SQLite + FTS5 through the S2 VFS, encryption on). The helpers are
//! S1's `engine.rs` and the `load` stage of S1's `stages.rs`, without the
//! redb + tantivy branch.
//!
//! The load also writes `words.txt`: search terms of chosen Zipf ranks, so
//! the server can query the stores without generating the corpus.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use crate::Args;
use crate::json::Json;
use crate::model::{Intent, R, Store, StoreError};
use crate::sqlite::SqliteStore;
use crate::workload::{self, Corpus, Rng};

pub static CORPUS: LazyLock<Corpus> = LazyLock::new(Corpus::new);

const LOAD_BATCH: u32 = 500;
const DONE: &str = "done.json";
pub const WORDS_FILE: &str = "words.txt";
/// Zipf ranks of the words in `words.txt`, most frequent first.
const WORD_RANKS: [usize; 5] = [5, 20, 100, 1_000, 5_000];

pub fn account_directory(data: &Path, account: u32) -> PathBuf {
    data.join("ref").join(format!("a{account:02}"))
}

pub fn is_loaded(data: &Path, account: u32) -> bool {
    account_directory(data, account).join(DONE).exists()
}

/// Opens the store of `account` with the corpus, for the commands that
/// generate messages (load, latency).
pub fn open_with_corpus(directory: &Path, account: u32) -> R<SqliteStore> {
    SqliteStore::open(directory, account, false, "FULL", Some(&CORPUS))
}

/// Builds the reference accounts `0..accounts` that are not built yet (an
/// account directory without its `done.json` is rebuilt from empty), then
/// writes the words file.
pub fn run(args: &Args) -> Result<Json, String> {
    let data = args.path("data")?;
    let accounts: u32 = args.number("accounts")?;
    let threads: usize = args.number("threads")?;
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            scope.spawn(|| {
                loop {
                    let account = next.fetch_add(1, Ordering::Relaxed) as u32;
                    if account >= accounts {
                        break;
                    }
                    let outcome = load_account(&data, account);
                    if let Ok(mut done) = results.lock() {
                        done.push((account, outcome));
                    }
                }
            });
        }
    });
    let mut results = results
        .into_inner()
        .map_err(|_| "a load thread panicked".to_owned())?;
    results.sort_by_key(|(account, _)| *account);
    let mut pass = results.len() == accounts as usize;
    let mut per_account = Vec::new();
    for (account, outcome) in results {
        match outcome {
            Ok(json) => per_account.push(json),
            Err(error) => {
                pass = false;
                per_account.push(
                    Json::obj()
                        .with("account", u64::from(account))
                        .with("error", error.0),
                );
            }
        }
    }
    let words: Vec<&str> = WORD_RANKS.iter().map(|&rank| CORPUS.word(rank)).collect();
    std::fs::write(data.join("ref").join(WORDS_FILE), words.join("\n") + "\n")
        .map_err(|error| format!("writing the words file: {error}"))?;
    Ok(Json::obj()
        .with("pass", pass)
        .with("engine", "sqlite + fts5, S2 VFS (AES-256-GCM-SIV pages)")
        .with("accounts", u64::from(accounts))
        .with("threads", threads)
        .with("seconds_this_run", started.elapsed().as_secs_f64())
        .with("store_bytes_all_accounts", tree_size(&data.join("ref")))
        .with(
            "word_ranks",
            WORD_RANKS
                .iter()
                .map(|&rank| rank as u64)
                .collect::<Vec<u64>>(),
        )
        .with("per_account", Json::Arr(per_account)))
}

fn load_account(data: &Path, account: u32) -> R<Json> {
    let directory = account_directory(data, account);
    let marker = directory.join(DONE);
    if let Ok(done) = std::fs::read_to_string(&marker) {
        return Ok(Json::obj()
            .with("account", u64::from(account))
            .with("resumed", true)
            .with("done", done.trim().to_owned()));
    }
    if directory.exists() {
        std::fs::remove_dir_all(&directory).map_err(|e| StoreError::new("clearing", e))?;
    }
    std::fs::create_dir_all(&directory).map_err(|e| StoreError::new("mkdir", e))?;
    let messages = workload::account_messages(account);
    let started = Instant::now();
    let mut store = open_with_corpus(&directory, account)?;
    let last_seq = build_account(&mut store, account, messages)?;
    drop(store);
    let text_bytes: u64 = (0..messages)
        .map(|number| CORPUS.text_len(workload::blob_ref(account, number)) as u64)
        .sum();
    let mail_bytes: u64 = (0..messages)
        .map(|number| u64::from(CORPUS.message(account, number).0.size))
        .sum();
    let summary = Json::obj()
        .with("account", u64::from(account))
        .with("messages", u64::from(messages))
        .with("last_seq", last_seq)
        .with("mail_bytes_represented", mail_bytes)
        .with("indexed_text_bytes", text_bytes)
        .with("store_bytes", tree_size(&directory))
        .with("build_seconds", started.elapsed().as_secs_f64());
    std::fs::write(&marker, summary.render()).map_err(|e| StoreError::new("done marker", e))?;
    Ok(summary)
}

fn tree_size(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                tree_size(&path)
            } else {
                entry.metadata().map_or(0, |meta| meta.len())
            }
        })
        .sum()
}

/// Creates the mailboxes, appends `messages` messages and runs the tail
/// activity: one reference account (S1 `engine::build_account`).
fn build_account(store: &mut dyn Store, account: u32, messages: u32) -> R<u64> {
    let intents: Vec<Intent> = workload::MAILBOXES
        .iter()
        .map(|name| Intent::CreateMailbox {
            name: (*name).to_owned(),
        })
        .collect();
    store.submit(&intents)?;
    let mut number = 0;
    while number < messages {
        let stop = (number + LOAD_BATCH).min(messages);
        let intents: Vec<Intent> = (number..stop).map(|n| append_intent(account, n)).collect();
        store.submit(&intents)?;
        number = stop;
    }
    tail_activity(store, account, messages)
}

/// The append intent of generated message `number` of `account`.
fn append_intent(account: u32, number: u32) -> Intent {
    let (message, mailbox) = CORPUS.message(account, number);
    let text = CORPUS.body_text(message.blob);
    Intent::Append {
        mailbox,
        message,
        text,
    }
}

/// The activity after a bulk load that gives incremental resync something
/// to return (S1 `engine::tail_activity`).
fn tail_activity(store: &mut dyn Store, account: u32, messages: u32) -> R<u64> {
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
