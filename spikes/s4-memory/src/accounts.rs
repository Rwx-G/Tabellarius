//! The account stores of the skeleton, shaped as AD-3 shapes them: per
//! account one write connection and a read pool, SQLite work on the
//! runtime's blocking pool only. With channels on, each account also has
//! its writer task fed by a bounded submission channel, and a bounded
//! broadcast channel that tells IDLE and push sessions about commits.
//!
//! The touch is what the stores went through before the idle period:
//! - light: each read connection lists the 50 newest INBOX messages, asks
//!   for the last 100 changes and runs one word search; the writer commits
//!   one keyword change (an account in ordinary use, as S1 measured idle);
//! - fill: each read connection lists the whole INBOX, reads every change
//!   and runs every search of the words file; the writer commits keyword
//!   changes spread over the whole message table, so every connection's
//!   page cache reaches its ceiling (the worst case after a busy period).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Semaphore, broadcast, mpsc, oneshot};

use crate::model::{Intent, Query, Store};
use crate::populate;
use crate::sqlite::SqliteStore;
use crate::workload;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Touch {
    Light,
    Fill,
}

impl Touch {
    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "light" => Ok(Touch::Light),
            "fill" => Ok(Touch::Fill),
            other => Err(format!("touch={other}: light or fill")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Touch::Light => "light",
            Touch::Fill => "fill",
        }
    }
}

/// Bounded channel depths, in messages.
#[derive(Clone, Copy, Debug)]
pub struct Depths {
    pub submissions: usize,
    pub events: usize,
}

pub struct Settings {
    pub data: PathBuf,
    pub accounts: u32,
    pub readers: usize,
    pub touch: Touch,
    pub channels: Option<Depths>,
}

/// A writer submission, as a front-end hands it to the account's writer.
pub struct Submission {
    intents: Vec<Intent>,
    reply: oneshot::Sender<Result<u64, String>>,
}

/// A commit notification for IDLE and push sessions.
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub seq: u64,
}

pub struct Account {
    pub id: u32,
    writer: Arc<Mutex<SqliteStore>>,
    readers: Mutex<Vec<SqliteStore>>,
    reader_permits: Semaphore,
    submissions: Option<mpsc::Sender<Submission>>,
    events: Option<broadcast::Sender<Event>>,
    /// The seq of the last commit, for a session that lagged behind the
    /// event channel.
    last_seq: Arc<AtomicU64>,
}

fn blocking_failed(error: tokio::task::JoinError) -> String {
    format!("blocking task: {error}")
}

impl Account {
    /// Runs `work` on a read connection of the pool, on the blocking pool.
    pub async fn read<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&mut SqliteStore) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let _permit = self
            .reader_permits
            .acquire()
            .await
            .map_err(|error| error.to_string())?;
        let mut reader = self
            .readers
            .lock()
            .map_err(|_| "reader pool poisoned".to_owned())?
            .pop()
            .ok_or_else(|| "reader pool empty under a permit".to_owned())?;
        let (reader, result) = tokio::task::spawn_blocking(move || {
            let result = work(&mut reader);
            (reader, result)
        })
        .await
        .map_err(blocking_failed)?;
        self.readers
            .lock()
            .map_err(|_| "reader pool poisoned".to_owned())?
            .push(reader);
        result
    }

    /// Commits `intents`: through the writer task when channels are on,
    /// directly on the blocking pool otherwise.
    pub async fn submit(self: &Arc<Self>, intents: Vec<Intent>) -> Result<u64, String> {
        match &self.submissions {
            Some(sender) => {
                let (reply, answer) = oneshot::channel();
                sender
                    .send(Submission { intents, reply })
                    .await
                    .map_err(|_| "the writer task has stopped".to_owned())?;
                answer
                    .await
                    .map_err(|_| "the writer task dropped the reply".to_owned())?
            }
            None => commit(Arc::clone(&self.writer), intents).await,
        }
    }

    /// A receiver of commit notifications, when channels are on.
    pub fn subscribe(&self) -> Option<broadcast::Receiver<Event>> {
        self.events.as_ref().map(broadcast::Sender::subscribe)
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq.load(Ordering::Acquire)
    }
}

async fn commit(writer: Arc<Mutex<SqliteStore>>, intents: Vec<Intent>) -> Result<u64, String> {
    tokio::task::spawn_blocking(move || {
        writer
            .lock()
            .map_err(|_| "writer poisoned".to_owned())?
            .submit(&intents)
            .map_err(|error| error.0)
    })
    .await
    .map_err(blocking_failed)?
}

/// The writer task of one account: one submission at a time, each
/// committed on the blocking pool, then announced to the sessions.
async fn writer_task(
    writer: Arc<Mutex<SqliteStore>>,
    mut submissions: mpsc::Receiver<Submission>,
    events: broadcast::Sender<Event>,
    last_seq: Arc<AtomicU64>,
) {
    while let Some(Submission { intents, reply }) = submissions.recv().await {
        let result = commit(Arc::clone(&writer), intents).await;
        if let Ok(seq) = result {
            last_seq.store(seq, Ordering::Release);
            // No receiver is not an error: no session is listening.
            let _ = events.send(Event { seq });
        }
        let _ = reply.send(result);
    }
}

fn open_account(directory: &Path, account: u32, readers: usize) -> Result<Account, String> {
    let open = || {
        SqliteStore::open(directory, account, false, "FULL", None)
            .map_err(|error| format!("account {account}: {}", error.0))
    };
    let mut writer = open()?;
    let last_seq = writer
        .meta()
        .map_err(|error| format!("account {account}: {}", error.0))?
        .last_seq;
    let readers = (0..readers)
        .map(|_| open())
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Account {
        id: account,
        writer: Arc::new(Mutex::new(writer)),
        reader_permits: Semaphore::new(readers.len()),
        readers: Mutex::new(readers),
        submissions: None,
        events: None,
        last_seq: Arc::new(AtomicU64::new(last_seq)),
    })
}

/// Opens every account (writer and read pool), starts the writer tasks when
/// channels are on, and touches every connection.
pub async fn open_all(settings: &Settings) -> Result<Vec<Arc<Account>>, String> {
    let words = std::fs::read_to_string(settings.data.join("ref").join(populate::WORDS_FILE))
        .map_err(|error| format!("the words file: {error}"))?;
    let words: Arc<Vec<String>> = Arc::new(words.lines().map(str::to_owned).collect());
    let mut opening = Vec::new();
    for account in 0..settings.accounts {
        if !populate::is_loaded(&settings.data, account) {
            return Err(format!("account {account} is not loaded"));
        }
        let directory = populate::account_directory(&settings.data, account);
        let readers = settings.readers;
        opening.push(tokio::task::spawn_blocking(move || {
            open_account(&directory, account, readers)
        }));
    }
    let mut accounts = Vec::new();
    for task in opening {
        let mut account = task.await.map_err(blocking_failed)??;
        if let Some(depths) = settings.channels {
            let (submissions, receiver) = mpsc::channel(depths.submissions);
            let (events, _) = broadcast::channel(depths.events);
            tokio::spawn(writer_task(
                Arc::clone(&account.writer),
                receiver,
                events.clone(),
                Arc::clone(&account.last_seq),
            ));
            account.submissions = Some(submissions);
            account.events = Some(events);
        }
        accounts.push(Arc::new(account));
    }
    let mut touching = Vec::new();
    for account in &accounts {
        touching.push(tokio::spawn(touch(
            Arc::clone(account),
            settings.touch,
            settings.readers,
            Arc::clone(&words),
        )));
    }
    for task in touching {
        task.await
            .map_err(|error| format!("touch task: {error}"))??;
    }
    Ok(accounts)
}

/// Touches every read connection of `account` (taken one after the other,
/// each kept out of the pool until all are touched) and its writer.
async fn touch(
    account: Arc<Account>,
    touch: Touch,
    readers: usize,
    words: Arc<Vec<String>>,
) -> Result<(), String> {
    let id = account.id;
    let mut taken = Vec::new();
    for _ in 0..readers {
        let mut reader = account
            .readers
            .lock()
            .map_err(|_| "reader pool poisoned".to_owned())?
            .pop()
            .ok_or_else(|| "reader pool shorter than its size".to_owned())?;
        let words = Arc::clone(&words);
        let reader = tokio::task::spawn_blocking(move || {
            read_touch(&mut reader, touch, &words)
                .map(|()| reader)
                .map_err(|error| format!("account {id}: {error}"))
        })
        .await
        .map_err(blocking_failed)??;
        taken.push(reader);
    }
    account
        .readers
        .lock()
        .map_err(|_| "reader pool poisoned".to_owned())?
        .extend(taken);
    let messages = account
        .read(|reader| reader.meta().map_err(|error| error.0))
        .await?
        .next_message
        .saturating_sub(1)
        .max(1);
    match touch {
        Touch::Light => {
            let message = 1 + (u64::from(id) * 7) % messages;
            account
                .submit(vec![Intent::SetKeywords {
                    message,
                    keywords: workload::KW_SEEN | workload::KW_FLAGGED,
                }])
                .await?;
        }
        Touch::Fill => {
            const SPREAD: u64 = 2_000;
            const BATCH: u64 = 200;
            let step = (messages / SPREAD).max(1);
            for first in (0..SPREAD).step_by(BATCH as usize) {
                let intents = (first..first + BATCH)
                    .map(|k| Intent::SetKeywords {
                        message: 1 + (k * step) % messages,
                        keywords: workload::KW_SEEN,
                    })
                    .collect();
                account.submit(intents).await?;
            }
        }
    }
    Ok(())
}

fn read_touch(reader: &mut SqliteStore, touch: Touch, words: &[String]) -> Result<(), String> {
    let mut run = || -> crate::model::R<()> {
        let inbox = reader
            .mailbox(workload::INBOX)?
            .map_or(1, |mailbox| mailbox.uidnext);
        let last_seq = reader.meta()?.last_seq;
        match touch {
            Touch::Light => {
                reader.list(workload::INBOX, inbox.saturating_sub(50), inbox)?;
                reader.changes(workload::INBOX, last_seq.saturating_sub(100))?;
                if let Some(word) = words.get(2) {
                    reader.search(&Query::Word(word.clone()))?;
                }
            }
            Touch::Fill => {
                reader.list(workload::INBOX, 1, u32::MAX)?;
                reader.changes(workload::INBOX, 0)?;
                for word in words {
                    reader.search(&Query::Word(word.clone()))?;
                }
            }
        }
        Ok(())
    };
    run().map_err(|error| error.0)
}

/// The UIDs of the INBOX of `account`, as an IMAP SELECT keeps them.
pub async fn select_inbox(account: &Arc<Account>) -> Result<Vec<u32>, String> {
    account
        .read(|reader| {
            reader
                .mailbox_uids(workload::INBOX)
                .map_err(|error| error.0)
        })
        .await
        .map(|mut uids| {
            uids.shrink_to_fit();
            uids
        })
}
