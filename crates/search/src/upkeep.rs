//! The work the index needs on its own: to be built from the messages where
//! it is not there yet, or where a new version writes other rows, and to be
//! merged after deletions.

use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_store::{DatabaseName, DerivedBuild, DerivedTx, Reached, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    SEARCH_BUILD_RETRY_INTERVAL, SEARCH_REBUILD_STEP_BYTES, SEARCH_REBUILD_STEP_MESSAGES,
    SEARCH_UPKEEP_INTERVAL,
};
use tokio::time::sleep;

use crate::family::{IndexError, SearchFamily, WORDS};
use crate::merge::{self, Counted, Merge};
use crate::text::{IndexedText, row_id};

/// Who counts the memory a message takes while it is read: the deliveries,
/// whose bounds then hold for the messages the index is built from too.
pub trait ReadingTurns: Send + Sync {
    /// The memory of one message, given back when it is dropped.
    type Turn: Send + 'static;

    /// Waits until a message of `size` bytes may be read. `None` when the
    /// server stops.
    fn turn(&self, size: usize) -> impl Future<Output = Option<Self::Turn>> + Send;
}

/// What the upkeep of one account did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tended {
    /// The messages that were indexed.
    pub indexed: u64,
    /// Those of them whose bytes are gone or damaged: nothing finds them by a
    /// text.
    pub unreadable: u64,
    /// The steps a merge took, or zero when none was due.
    pub merge_steps: u64,
}

/// Looks after the index of each account, one after the other, every
/// [`SEARCH_UPKEEP_INTERVAL`], until the store is closed. `accounts` gives
/// those there are at the start of a round. An account whose index could not
/// be built, for want of room on the disk for instance, has no search of a
/// text: it is tried again every [`SEARCH_BUILD_RETRY_INTERVAL`].
pub async fn run<R: ReadingTurns>(
    store: &Store,
    clock: &dyn Clock,
    turns: &R,
    accounts: impl Fn() -> Vec<AccountId>,
) {
    loop {
        let Some(mut unbuilt) = round(store, clock, turns, accounts()).await else {
            return;
        };
        let mut left = SEARCH_UPKEEP_INTERVAL;
        while !unbuilt.is_empty() && left > SEARCH_BUILD_RETRY_INTERVAL {
            sleep(SEARCH_BUILD_RETRY_INTERVAL).await;
            left -= SEARCH_BUILD_RETRY_INTERVAL;
            match round(store, clock, turns, unbuilt).await {
                Some(still) => unbuilt = still,
                None => return,
            }
        }
        sleep(left).await;
    }
}

/// Looks after `accounts` once, and gives those whose index is still not
/// built, or `None` once the store is closed.
async fn round<R: ReadingTurns>(
    store: &Store,
    clock: &dyn Clock,
    turns: &R,
    accounts: Vec<AccountId>,
) -> Option<Vec<AccountId>> {
    let mut unbuilt = Vec::new();
    for account in accounts {
        match tend(store, clock, turns, account).await {
            Ok(tended) => log(account, tended),
            Err(StoreError::Closed) => return None,
            // It was deleted since the round began.
            Err(StoreError::UnknownAccount { .. }) => {}
            Err(error) => {
                tracing::error!(%account, "the index of the mail is not looked after: {error}");
                if !matches!(build_of(store, account).await, Ok(DerivedBuild::Done)) {
                    unbuilt.push(account);
                }
            }
        }
    }
    Some(unbuilt)
}

fn log(account: AccountId, tended: Tended) {
    if tended.indexed > 0 {
        tracing::info!(%account, messages = tended.indexed, "the mail was indexed");
    }
    if tended.merge_steps > 0 {
        tracing::info!(%account, steps = tended.merge_steps, "the index was merged");
    }
}

/// Builds what is missing of the index of `account`, then merges it when that
/// is due. What a stop cuts goes on from there the next time.
///
/// Each step is a short transaction, and the next one waits for as long as
/// the last one took: the batches of the account commit in between. The
/// account counts as unused meanwhile.
pub async fn tend<R: ReadingTurns>(
    store: &Store,
    clock: &dyn Clock,
    turns: &R,
    account: AccountId,
) -> Result<Tended, StoreError> {
    let mut tended = Tended::default();
    while let DerivedBuild::Waiting { position } = build_of(store, account).await? {
        let pause = Pause::from_now(clock);
        let step = rebuild_step(store, turns, account, position).await?;
        tended.indexed += step.indexed;
        tended.unreadable += step.unreadable;
        pause.wait(clock).await;
    }
    let name = DatabaseName::Account(account);
    let counted = Counted::read(store, name).await?;
    loop {
        let pause = Pause::from_now(clock);
        let now = store.wall_time_unix_ms()?;
        let step = move |tx: &DerivedTx<'_>| merge::step(tx, now, counted);
        match store
            .tend_derived::<SearchFamily, _>(name, WORDS, step)
            .await?
        {
            Merge::NotDue => return Ok(tended),
            Merge::UnderWay => tended.merge_steps += 1,
            Merge::Done => {
                tended.merge_steps += 1;
                return Ok(tended);
            }
        }
        pause.wait(clock).await;
    }
}

/// Where the build of the index of `account` is.
pub(crate) async fn build_of(
    store: &Store,
    account: AccountId,
) -> Result<DerivedBuild, StoreError> {
    let name = DatabaseName::Account(account);
    store.derived_build::<SearchFamily>(name, WORDS).await
}

/// The time a step took, for which the next one waits.
struct Pause {
    begun: Duration,
}

impl Pause {
    fn from_now(clock: &dyn Clock) -> Self {
        Self {
            begun: clock.monotonic(),
        }
    }

    async fn wait(self, clock: &dyn Clock) {
        /// So that a writer that waits is awake before the next step.
        const AT_LEAST: Duration = Duration::from_millis(1);
        sleep(clock.monotonic().saturating_sub(self.begun).max(AT_LEAST)).await;
    }
}

/// A message to index.
struct Unindexed {
    id: MessageId,
    size: usize,
}

/// The next messages to index, the newest first, from those before `position`.
async fn unindexed(
    store: &Store,
    account: AccountId,
    position: Option<i64>,
) -> Result<Vec<Unindexed>, StoreError> {
    let name = DatabaseName::Account(account);
    let most = i64::try_from(SEARCH_REBUILD_STEP_MESSAGES).unwrap_or(i64::MAX);
    let rows: Vec<(i64, i64)> = store
        .read_aside(name, move |connection| {
            connection
                .prepare(
                    "SELECT id, size FROM messages WHERE id < ?1
                     ORDER BY id DESC LIMIT ?2",
                )?
                .query_map((position.unwrap_or(i64::MAX), most), |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect()
        })
        .await?;
    // No message has the key zero.
    let unindexed = rows.into_iter().filter_map(|(key, size)| {
        Some(Unindexed {
            id: MessageId::from_allocated(NonZeroU64::new(key.cast_unsigned())?),
            size: usize::try_from(size).unwrap_or(usize::MAX),
        })
    });
    Ok(unindexed.collect())
}

/// Indexes the next messages before `position`, in one transaction.
async fn rebuild_step<R: ReadingTurns>(
    store: &Store,
    turns: &R,
    account: AccountId,
    position: Option<i64>,
) -> Result<Tended, StoreError> {
    let messages = unindexed(store, account, position).await?;
    let mut texts = Vec::with_capacity(messages.len());
    let mut length = 0;
    let mut reached = Reached::End;
    // The turn of the last message is kept to the end: it is larger than the
    // texts of those before it. It is given back before the next one is asked
    // for, or both could wait for each other.
    let mut turn = None;
    for message in messages {
        drop(turn.take());
        reached = Reached::Position(row_id(message.id));
        let (text, taken) = text_of(store, turns, account, &message).await?;
        turn = Some(taken);
        length += text.as_ref().map_or(0, IndexedText::length);
        texts.push((message.id, text));
        if length >= SEARCH_REBUILD_STEP_BYTES {
            break;
        }
    }
    let name = DatabaseName::Account(account);
    let written = Arc::new(Mutex::new(Tended::default()));
    let counted = Arc::clone(&written);
    let write = move |tx: &DerivedTx<'_>| {
        let tended = write_texts(tx, &texts)?;
        *counted.lock().unwrap_or_else(PoisonError::into_inner) = tended;
        Ok(())
    };
    store
        .step_derived_build::<SearchFamily>(name, WORDS, position, reached, write)
        .await?;
    drop(turn);
    let tended = *written.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(tended)
}

/// Writes the rows of the messages that are still there: one destroyed since
/// its bytes were read must not come back. One without a text, whose bytes
/// are lost, has rows all the same, which nothing finds.
fn write_texts(
    tx: &DerivedTx<'_>,
    texts: &[(MessageId, Option<IndexedText>)],
) -> Result<Tended, IndexError> {
    let mut tended = Tended::default();
    let mut message = tx.statement("SELECT 1 FROM messages WHERE id = ?1")?;
    for (id, text) in texts {
        if message.query_optional([row_id(*id)], |_| Ok(()))?.is_none() {
            continue;
        }
        match text {
            Some(text) => text.write(tx, *id)?,
            None => {
                tended.unreadable += 1;
                IndexedText::default().write(tx, *id)?;
            }
        }
        tended.indexed += 1;
    }
    Ok(tended)
}

/// The text of `message`, or `None` when its bytes are gone or damaged. With it
/// comes the turn the message was read under.
///
/// # Errors
///
/// Any other reason the bytes cannot be read for: it may pass, and a message
/// taken for one without a text would never be read again.
async fn text_of<R: ReadingTurns>(
    store: &Store,
    turns: &R,
    account: AccountId,
    message: &Unindexed,
) -> Result<(Option<IndexedText>, R::Turn), StoreError> {
    let turn = turns.turn(message.size).await.ok_or(StoreError::Closed)?;
    let bytes = Vec::with_capacity(message.size);
    let opened = store.open_message_aside(account, message.id, bytes);
    let bytes = match opened.await {
        Ok(Some((_, bytes))) => bytes,
        // It was destroyed since, which the step sees again.
        Ok(None) => return Ok((None, turn)),
        Err(error @ (StoreError::Closed | StoreError::UnknownAccount { .. })) => return Err(error),
        Err(error) if error.is_blob_lost() => {
            tracing::error!(
                %account,
                message = %message.id,
                "a message cannot be read, and no search of a text finds it: {error}"
            );
            return Ok((None, turn));
        }
        Err(error) => {
            tracing::warn!(%account, message = %message.id, "a message cannot be read yet");
            return Err(error);
        }
    };
    // The reading goes on when its caller leaves, with its turn.
    store
        .run_blocking(move || {
            let text = IndexedText::of(&tabellarius_mime::read(&bytes), &bytes);
            (Some(text), turn)
        })
        .await
}
