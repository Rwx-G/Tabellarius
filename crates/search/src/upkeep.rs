//! The work the index needs on its own: to be built from the messages where
//! it is not there yet, or where a new version writes other rows, and to be
//! merged after deletions.

use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_store::{
    DatabaseName, DerivedBuild, DerivedTx, Reached, Rounds, Store, StoreError,
};
use tabellarius_types::Clock;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    SEARCH_BUILD_RETRY_INTERVAL, SEARCH_DISK_TRIES, SEARCH_REBUILD_STEP_BYTES,
    SEARCH_REBUILD_STEP_MESSAGES, SEARCH_UNREAD_GIVEN_UP_AFTER, SEARCH_UNREAD_MESSAGES_MAX,
    SEARCH_UNREAD_TRIES_MIN, SEARCH_UPKEEP_INTERVAL,
};
use tokio::time::sleep;

use crate::authors;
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
    /// Those the index goes without: nothing finds them by a text until their
    /// bytes can be read.
    pub unreadable: u64,
    /// Those a build that is not over waits for, whose bytes cannot be read for
    /// now.
    pub awaited: u64,
    /// The steps a merge took, or zero when none was due.
    pub merge_steps: u64,
}

impl Tended {
    fn add(&mut self, step: Self) {
        self.indexed += step.indexed;
        self.unreadable += step.unreadable;
    }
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
pub(crate) async fn round<R: ReadingTurns>(
    store: &Store,
    clock: &dyn Clock,
    turns: &R,
    accounts: Vec<AccountId>,
) -> Option<Vec<AccountId>> {
    let mut unbuilt = Vec::new();
    for account in accounts {
        match tend(store, clock, turns, account).await {
            Ok(tended) => {
                log(account, tended);
                if tended.awaited > 0 {
                    unbuilt.push(account);
                }
            }
            Err(StoreError::Closed) => return None,
            // It was deleted since the round began.
            Err(StoreError::UnknownAccount { .. }) => {}
            Err(error) => {
                tracing::error!(%account, "the index of the mail is not looked after: {error}");
                let has_words = matches!(build_of(store, account).await, Ok(DerivedBuild::Done));
                if !has_words || !matches!(authors::is_built(store, account).await, Ok(true)) {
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
    if tended.awaited > 0 {
        tracing::error!(
            %account,
            messages = tended.awaited,
            "messages cannot be read yet, and no text is searched in the account until then"
        );
    }
}

/// Builds what is missing of the index of `account`, and merges it when that is
/// due. What a stop cuts goes on from there the next time.
///
/// A message whose bytes cannot be read is noted, and the index goes on without
/// it. Each call tries those noted again, for as long as they are there, and
/// indexes those it can read. When the reason may pass, the build is not over
/// until they failed for [`SEARCH_UNREAD_GIVEN_UP_AFTER`]. This counts only the
/// failures of a call that read another message: where nothing can be read the
/// disk is at fault, and the call ends with its error.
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
    let reader = Reader {
        store,
        turns,
        account,
    };
    // It takes a small part of the time of the words, and reads no message.
    let known = authors::build(store, clock, account).await;
    if let Err(error @ (StoreError::Closed | StoreError::UnknownAccount { .. })) = known {
        return Err(error);
    }
    let built = reader.build(clock).await;
    if let Err(StoreError::Closed | StoreError::UnknownAccount { .. }) = built {
        return built;
    }
    // The words of destroyed messages have their time to leave, whatever the
    // build waits for.
    let merge_steps = merge(store, clock, account).await;
    known?;
    Ok(Tended {
        merge_steps: merge_steps?,
        ..built?
    })
}

/// Merges the index of `account` when that is due, and gives the steps it took.
async fn merge(store: &Store, clock: &dyn Clock, account: AccountId) -> Result<u64, StoreError> {
    let name = DatabaseName::Account(account);
    let counted = Counted::read(store, name).await?;
    let mut steps = 0;
    loop {
        let pause = Pause::from_now(clock);
        let now = store.wall_time_unix_ms()?;
        let step = move |tx: &DerivedTx<'_>| merge::step(tx, now, counted);
        match store
            .tend_derived::<SearchFamily, _>(name, WORDS, step)
            .await?
        {
            Merge::NotDue => return Ok(steps),
            Merge::UnderWay => steps += 1,
            Merge::Done => return Ok(steps + 1),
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
pub(crate) struct Pause {
    begun: Duration,
}

impl Pause {
    pub(crate) fn from_now(clock: &dyn Clock) -> Self {
        Self {
            begun: clock.monotonic(),
        }
    }

    pub(crate) async fn wait(self, clock: &dyn Clock) {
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

impl Unindexed {
    /// The message with this `key`: none has the key zero.
    fn of(key: i64, size: i64) -> Option<Self> {
        Some(Self {
            id: MessageId::from_allocated(NonZeroU64::new(key.cast_unsigned())?),
            size: usize::try_from(size).unwrap_or(usize::MAX),
        })
    }
}

/// A message that is noted.
struct Noted {
    message: Unindexed,
    note: Note,
}

/// What is known of a message whose bytes could not be read.
#[derive(Clone, Copy)]
struct Note {
    first_failed_at_unix_ms: i64,
    failures: u32,
    /// Whether the index does without it, and the build waits for it no more.
    is_given_up: bool,
}

/// What a call learns of the disk as it reads.
#[derive(Default)]
struct Round {
    /// Whether the bytes of a message could be read.
    has_read: bool,
    /// The messages noted for the first time, for a reason that may pass.
    noted: usize,
}

/// What came of reading a message.
enum Read {
    Text(IndexedText),
    /// Its bytes are gone or damaged.
    Lost(StoreError),
    /// Any other reason: it may pass.
    Failed(StoreError),
}

/// What the index has of a message.
enum Row {
    Text(IndexedText),
    /// Nothing, and a note.
    Unread(Note),
}

/// Reads the messages of one account to index them.
struct Reader<'a, R> {
    store: &'a Store,
    turns: &'a R,
    account: AccountId,
}

impl<R: ReadingTurns> Reader<'_, R> {
    fn database(&self) -> DatabaseName {
        DatabaseName::Account(self.account)
    }

    async fn build(&self, clock: &dyn Clock) -> Result<Tended, StoreError> {
        let mut round = Round::default();
        let mut tended = self.try_again(clock, &mut round).await?;
        while let DerivedBuild::Waiting { position } = build_of(self.store, self.account).await? {
            let pause = Pause::from_now(clock);
            let step = self.step(position, &mut round).await?;
            tended.add(step);
            if step.awaited > 0 {
                tended.awaited = step.awaited;
                break;
            }
            pause.wait(clock).await;
        }
        Ok(tended)
    }

    /// Reads the noted messages again, those that failed the fewest times first,
    /// until [`SEARCH_UNREAD_MESSAGES_MAX`] of them fail.
    async fn try_again(&self, clock: &dyn Clock, round: &mut Round) -> Result<Tended, StoreError> {
        let mut tended = Tended::default();
        let mut failed = Vec::new();
        let mut rounds = Rounds::default();
        loop {
            let noted = self.noted(failed.len() + SEARCH_REBUILD_STEP_MESSAGES);
            let mut noted = noted.await?;
            noted.retain(|noted| !failed.contains(&noted.message.id));
            noted.truncate(SEARCH_UNREAD_MESSAGES_MAX - failed.len());
            if noted.is_empty() {
                return Ok(tended);
            }
            let ids = noted.iter().map(|noted| noted.message.id);
            rounds.begin(ids.collect::<Vec<_>>())?;
            let mut unread = Vec::new();
            for Noted { message, note } in noted {
                let pause = Pause::from_now(clock);
                let (read, turn) = self.read(&message, round).await?;
                let note = match read {
                    Read::Text(text) => {
                        let rows = vec![(message.id, Row::Text(text))];
                        tended.add(self.write(rows).await?);
                        drop(turn);
                        pause.wait(clock).await;
                        continue;
                    }
                    Read::Lost(_) => Note {
                        is_given_up: true,
                        ..note
                    },
                    Read::Failed(error) => {
                        drop(turn);
                        if !self.reads_another(round).await? {
                            return Err(error);
                        }
                        // A clock set back does not have it wait for the time
                        // it had.
                        let now = self.store.wall_time_unix_ms()?;
                        Note {
                            first_failed_at_unix_ms: note.first_failed_at_unix_ms.min(now),
                            ..note
                        }
                    }
                };
                failed.push(message.id);
                let failures = note.failures.saturating_add(1);
                unread.push((message.id, Row::Unread(Note { failures, ..note })));
            }
            let pause = Pause::from_now(clock);
            tended.add(self.write(unread).await?);
            pause.wait(clock).await;
        }
    }

    /// Writes `rows`, wherever the build is.
    async fn write(&self, rows: Vec<(MessageId, Row)>) -> Result<Tended, StoreError> {
        let write = move |tx: &DerivedTx<'_>| write_rows(tx, &rows);
        self.store
            .tend_derived::<SearchFamily, _>(self.database(), WORDS, write)
            .await
    }

    /// Indexes the next messages before `position`, in one transaction, or ends
    /// the build when there is none.
    async fn step(&self, position: Option<i64>, round: &mut Round) -> Result<Tended, StoreError> {
        let messages = self.unindexed(position).await?;
        if messages.is_empty() {
            return self.end(position).await;
        }
        let mut rows = Vec::with_capacity(messages.len());
        let mut length = 0;
        let mut failure = None;
        // The turn of the last message is kept to the end: it is larger than the
        // texts of those before it. It is given back before the next one is asked
        // for, or both could wait for each other.
        let mut turn = None;
        for message in messages {
            drop(turn.take());
            let (read, taken) = self.read(&message, round).await?;
            turn = Some(taken);
            let mut note = Note {
                first_failed_at_unix_ms: self.store.wall_time_unix_ms()?,
                failures: 1,
                is_given_up: false,
            };
            let row = match read {
                Read::Text(text) => {
                    length += text.length();
                    Row::Text(text)
                }
                Read::Lost(error) => {
                    self.log_given_up(message.id, &error);
                    note.is_given_up = true;
                    Row::Unread(note)
                }
                Read::Failed(error) => {
                    drop(turn.take());
                    if !self.reads_another(round).await? {
                        failure = Some(error);
                        break;
                    }
                    if round.noted == SEARCH_UNREAD_MESSAGES_MAX {
                        break;
                    }
                    round.noted += 1;
                    let (account, message) = (self.account, message.id);
                    tracing::warn!(%account, %message, "a message cannot be read yet: {error}");
                    Row::Unread(note)
                }
            };
            rows.push((message.id, row));
            if length >= SEARCH_REBUILD_STEP_BYTES {
                break;
            }
        }
        let Some(&(last, _)) = rows.last() else {
            return match failure {
                Some(error) => Err(error),
                None => Ok(Tended {
                    awaited: self.awaited().await?,
                    ..Tended::default()
                }),
            };
        };
        let reached = Reached::Position(row_id(last));
        let tended = self.write_step(position, reached, move |tx| write_rows(tx, &rows));
        let tended = tended.await?;
        drop(turn);
        failure.map_or(Ok(tended), Err)
    }

    /// Ends the build that is at `position`, unless it has a message to wait for.
    async fn end(&self, position: Option<i64>) -> Result<Tended, StoreError> {
        let since = u64::try_from(SEARCH_UNREAD_GIVEN_UP_AFTER.as_millis()).unwrap_or(u64::MAX);
        let since = self
            .store
            .wall_time_unix_ms()?
            .saturating_sub_unsigned(since);
        let read = self.store.read_aside(self.database(), move |connection| {
            connection.query_row(
                "SELECT count(*) FROM search_unread
                 WHERE is_given_up = 0 AND (first_failed_at > ?1 OR failures < ?2)",
                (since, SEARCH_UNREAD_TRIES_MIN),
                |row| row.get::<_, i64>(0),
            )
        });
        if read.await? > 0 {
            return Ok(Tended {
                awaited: self.awaited().await?,
                ..Tended::default()
            });
        }
        let give_up = |tx: &DerivedTx<'_>| {
            let given_up = tx.query_rows(
                "SELECT message_id FROM search_unread WHERE is_given_up = 0",
                [],
                |row| row.get::<_, i64>(0),
            )?;
            tx.execute("UPDATE search_unread SET is_given_up = 1", [])?;
            Ok(given_up)
        };
        let given_up = self.write_step(position, Reached::End, give_up).await?;
        let given_up = given_up.into_iter().filter_map(|key| Unindexed::of(key, 0));
        let mut tended = Tended::default();
        for message in given_up {
            self.log_given_up(message.id, &"it failed for a day");
            tended.unreadable += 1;
        }
        Ok(tended)
    }

    fn log_given_up(&self, message: MessageId, why: &dyn std::fmt::Display) {
        tracing::error!(
            account = %self.account,
            %message,
            "a message cannot be read, and no search of a text finds it until it can: {why}"
        );
    }

    /// The messages a build waits for.
    async fn awaited(&self) -> Result<u64, StoreError> {
        let read = self.store.read_aside(self.database(), |connection| {
            connection.query_row(
                "SELECT count(*) FROM search_unread WHERE is_given_up = 0",
                [],
                |row| row.get::<_, i64>(0),
            )
        });
        Ok(read.await?.cast_unsigned())
    }

    /// Writes with `write` and has the build go from `position` to `reached`, in
    /// one transaction.
    async fn write_step<T: Default + Send + 'static>(
        &self,
        position: Option<i64>,
        reached: Reached,
        write: impl FnOnce(&DerivedTx<'_>) -> Result<T, IndexError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let written = Arc::new(Mutex::new(T::default()));
        let kept = Arc::clone(&written);
        let write = move |tx: &DerivedTx<'_>| {
            *kept.lock().unwrap_or_else(PoisonError::into_inner) = write(tx)?;
            Ok(())
        };
        self.store
            .step_derived_build::<SearchFamily>(self.database(), WORDS, position, reached, write)
            .await?;
        let mut written = written.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(std::mem::take(&mut *written))
    }

    /// The next messages to index, the newest first, from those before
    /// `position`.
    async fn unindexed(&self, position: Option<i64>) -> Result<Vec<Unindexed>, StoreError> {
        let before = position.unwrap_or(i64::MAX);
        self.messages(
            "SELECT id, size FROM messages WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
            before,
            SEARCH_REBUILD_STEP_MESSAGES,
        )
        .await
    }

    /// The messages `sql` finds of those before `before`, `most` at most.
    async fn messages(
        &self,
        sql: &'static str,
        before: i64,
        most: usize,
    ) -> Result<Vec<Unindexed>, StoreError> {
        let read = self.store.read_aside(self.database(), move |connection| {
            connection
                .prepare(sql)?
                .query_map([before, count(most)], |row| {
                    Ok(Unindexed::of(row.get(0)?, row.get(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()
        });
        Ok(read.await?.into_iter().flatten().collect())
    }

    /// The first `most` messages that are noted, with those destroyed since.
    async fn noted(&self, most: usize) -> Result<Vec<Noted>, StoreError> {
        let read = self.store.read_aside(self.database(), move |connection| {
            connection
                .prepare(
                    "SELECT message_id, ifnull(size, 0), first_failed_at, failures, is_given_up
                     FROM search_unread LEFT JOIN messages ON messages.id = message_id
                     ORDER BY failures, message_id DESC LIMIT ?1",
                )?
                .query_map([count(most)], |row| {
                    let note = Note {
                        first_failed_at_unix_ms: row.get(2)?,
                        failures: row.get(3)?,
                        is_given_up: row.get(4)?,
                    };
                    let message = Unindexed::of(row.get(0)?, row.get(1)?);
                    Ok(message.map(|message| Noted { message, note }))
                })?
                .collect::<Result<Vec<_>, _>>()
        });
        Ok(read.await?.into_iter().flatten().collect())
    }

    /// Whether the bytes of a message can be read, now that those of another one
    /// cannot. Any may be on the part of the disk that fails, so some are taken
    /// from anywhere.
    async fn reads_another(&self, round: &mut Round) -> Result<bool, StoreError> {
        if round.has_read {
            return Ok(true);
        }
        let others = self.messages(
            "SELECT id, size FROM messages
             WHERE id IN (
                 SELECT id FROM messages
                 WHERE id < ?1 AND id NOT IN (SELECT message_id FROM search_unread)
                 ORDER BY random() LIMIT ?2
             )",
            i64::MAX,
            SEARCH_DISK_TRIES,
        );
        for message in others.await? {
            let (bytes, _turn) = self.bytes(&message).await?;
            if matches!(bytes, Ok(Some(_))) {
                round.has_read = true;
                break;
            }
        }
        Ok(round.has_read)
    }

    /// Reads `message`. With what comes of it is the turn it was read under.
    ///
    /// # Errors
    ///
    /// None that is about this message alone.
    async fn read(
        &self,
        message: &Unindexed,
        round: &mut Round,
    ) -> Result<(Read, R::Turn), StoreError> {
        let (bytes, turn) = self.bytes(message).await?;
        let bytes = match bytes {
            Ok(Some(bytes)) => bytes,
            // It was destroyed since, which the step sees again.
            Ok(None) => return Ok((Read::Text(IndexedText::default()), turn)),
            Err(error) if error.is_blob_lost() => return Ok((Read::Lost(error), turn)),
            Err(error) => return Ok((Read::Failed(error), turn)),
        };
        round.has_read = true;
        // The reading goes on when its caller leaves, with its turn.
        self.store
            .run_blocking(move || {
                let text = IndexedText::of(&tabellarius_mime::read(&bytes), &bytes);
                (Read::Text(text), turn)
            })
            .await
    }

    /// The bytes of `message`, or `None` when it is no more, and the turn they
    /// were read under.
    async fn bytes(&self, message: &Unindexed) -> Result<(BytesRead, R::Turn), StoreError> {
        let turn = self.turns.turn(message.size).await;
        let turn = turn.ok_or(StoreError::Closed)?;
        let bytes = Vec::with_capacity(message.size);
        let opened = self
            .store
            .open_message_aside(self.account, message.id, bytes);
        match opened.await {
            Err(error @ (StoreError::Closed | StoreError::UnknownAccount { .. })) => Err(error),
            opened => Ok((opened.map(|opened| opened.map(|(_, bytes)| bytes)), turn)),
        }
    }
}

type BytesRead = Result<Option<Vec<u8>>, StoreError>;

fn count(most: usize) -> i64 {
    i64::try_from(most).unwrap_or(i64::MAX)
}

/// Writes the rows of the messages that are still there: one destroyed since
/// its bytes were read must not come back. One that cannot be read has rows all
/// the same, which nothing finds.
fn write_rows(tx: &DerivedTx<'_>, rows: &[(MessageId, Row)]) -> Result<Tended, IndexError> {
    let mut tended = Tended::default();
    let mut message = tx.statement("SELECT 1 FROM messages WHERE id = ?1")?;
    let mut forget = tx.statement("DELETE FROM search_unread WHERE message_id = ?1")?;
    for (id, row) in rows {
        let key = row_id(*id);
        forget.execute([key])?;
        if message.query_optional([key], |_| Ok(()))?.is_none() {
            continue;
        }
        match row {
            Row::Text(text) => {
                text.write(tx, *id)?;
                tended.indexed += 1;
            }
            Row::Unread(note) => {
                if note.failures == 1 {
                    IndexedText::default().write(tx, *id)?;
                    tended.unreadable += u64::from(note.is_given_up);
                }
                tx.execute(
                    "INSERT INTO search_unread VALUES (?1, ?2, ?3, ?4)",
                    (
                        key,
                        note.first_failed_at_unix_ms,
                        note.failures,
                        note.is_given_up,
                    ),
                )?;
            }
        }
    }
    Ok(tended)
}
