//! The searches: how many run, for how long, and what they read.

use std::collections::HashMap;
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_mime::header_texts;
use tabellarius_query::{Query, Uid, fold};
use tabellarius_store::{DatabaseName, DerivedBuild, Snapshot, Store, StoreError};
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId, MessageId};
use tabellarius_types::limits::{
    MIME_HEADER_BLOCK_MAX_BYTES, SEARCH_DEADLINE, SEARCH_HEADERS_READ_MAX,
    SEARCH_INDEX_BYTES_PER_MESSAGE, SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT,
    SEARCH_INDEX_MEMORY_MAX_BYTES, SEARCH_MESSAGES_PER_PLACE, SEARCHES_AT_ONCE,
};
use tokio::sync::{OwnedMutexGuard, Semaphore, SemaphorePermit};
use tokio::time::timeout;

use crate::case::without_case;
use crate::evaluation::{Found, HeaderKey, HeadersRead, Member, find, header_keys};
use crate::family::{PARTS, WORDS};
use crate::merge::MESSAGES_AT_MOST;
use crate::segments::Segments;
use crate::sort::{self, SortBy};
use crate::terms::check;
use crate::thread::{Extent, ThreadedMessage, threaded};
use crate::upkeep::build_of;

/// Why a search has no answer. None holds what was searched.
#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    /// The mail of the account is being indexed: an answer now could lack
    /// messages, and nothing would say so. A search without a text has one.
    #[error("the mail is being indexed: a search of a text has no answer yet")]
    Unavailable,
    /// The search did not end within [`SEARCH_DEADLINE`], would read the header
    /// of more than [`SEARCH_HEADERS_READ_MAX`] messages, or would take more
    /// than half of [`SEARCH_INDEX_MEMORY_MAX_BYTES`] for its words, in an
    /// index of many segments. Or the messages to sort or to thread are so many
    /// that they would take more than all of it.
    #[error("the search costs too much")]
    TooCostly,
    /// A text without a letter or a digit is searched where the index has words
    /// alone. In a header of the index, such a text of three characters or more
    /// is found as any other.
    #[error("a text has no letter and no digit to look for")]
    NoWord,
    /// A text has more than
    /// [`SEARCH_TEXT_MAX_BYTES`](tabellarius_types::limits::SEARCH_TEXT_MAX_BYTES)
    /// or [`SEARCH_TEXT_WORDS_MAX`](tabellarius_types::limits::SEARCH_TEXT_WORDS_MAX).
    #[error("a text is too long to be searched")]
    TextTooLong,
    /// The database or the bytes of a message cannot be read.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Who counts the memory a search takes for the index, for the keys of a sort
/// and for Conversations: the deliveries, which then hold less at the same
/// time.
pub trait SearchMemory: Send + Sync {
    /// Memory in use, given back when it is dropped.
    type Taken: Send + Sync + 'static;

    /// Waits until a search may take `bytes`. `None` when the server stops.
    fn take(&self, bytes: u64) -> impl Future<Output = Option<Self::Taken>> + Send;
}

/// The searches of the server: one, so that its bounds hold for all of them.
pub struct Search {
    /// [`SEARCH_DEADLINE`], but in a test that holds a search.
    deadline: Duration,
    /// [`SEARCH_MESSAGES_PER_PLACE`], but in a test without as many messages.
    messages_per_place: usize,
    places: Semaphore,
    accounts: Mutex<HashMap<AccountId, Arc<tokio::sync::Mutex<()>>>>,
}

impl Default for Search {
    fn default() -> Self {
        Self::new()
    }
}

/// The turn of an account, whose lock goes with the last of its searches.
struct AccountTurn<'a> {
    search: &'a Search,
    account: AccountId,
    lock: Option<OwnedMutexGuard<()>>,
}

impl Drop for AccountTurn<'_> {
    fn drop(&mut self) {
        let mut accounts = self.search.lock_accounts();
        drop(self.lock.take());
        if accounts
            .get(&self.account)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            accounts.remove(&self.account);
        }
    }
}

impl Search {
    /// Searches of which [`SEARCHES_AT_ONCE`] run at once.
    pub fn new() -> Self {
        Self {
            deadline: SEARCH_DEADLINE,
            messages_per_place: SEARCH_MESSAGES_PER_PLACE,
            places: Semaphore::new(SEARCHES_AT_ONCE),
            accounts: Mutex::default(),
        }
    }

    fn lock_accounts(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<AccountId, Arc<tokio::sync::Mutex<()>>>> {
        self.accounts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The UIDs of the messages `query` finds in `mailbox` of `account`, in
    /// ascending order: none when there is no such Mailbox.
    ///
    /// It takes [`SEARCH_DEADLINE`] at most, the wait for its turn included.
    /// Then, or when the caller drops the future, the statement that runs is
    /// stopped at once. A search of a text takes
    /// [`SEARCH_INDEX_BYTES_PER_MESSAGE`] and
    /// [`SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT`] of what `memory` counts.
    ///
    /// # Errors
    ///
    /// Those of [`SearchError`].
    pub async fn find<M: SearchMemory>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        mailbox: MailboxId,
        query: Query,
    ) -> Result<Vec<Uid>, SearchError> {
        self.in_time(async {
            let matches = self.matches(store, memory, account, mailbox, query, uids_of);
            Ok(matches.await?.found)
        })
        .await
    }

    /// The messages [`Search::find`] finds, in the order of their UIDs, each
    /// with the MODSEQ it had when it was found.
    ///
    /// # Errors
    ///
    /// Those of [`SearchError`].
    pub async fn find_with_modseqs<M: SearchMemory>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        mailbox: MailboxId,
        query: Query,
    ) -> Result<Vec<FoundMessage>, SearchError> {
        self.in_time(async {
            let give = with_modseqs;
            let matches = self.matches(store, memory, account, mailbox, query, give);
            Ok(matches.await?.found)
        })
        .await
    }

    /// The UIDs of the messages [`Search::find`] finds, in the order of the
    /// keys `by`: the next one decides between messages the ones before find
    /// equal, and the order of the Mailbox between those all of them do,
    /// whether a key is reversed or not.
    ///
    /// It is one search with the turn, the time and the stop of one, and its
    /// keys take of what `memory` counts, before they are read. They are read
    /// after the messages were found, so one that is destroyed in between is
    /// left out. That memory comes with the answer ([`Held`]).
    ///
    /// # Errors
    ///
    /// Those of [`SearchError`]: [`SearchError::TooCostly`] when the keys of
    /// that many messages take more than [`SEARCH_INDEX_MEMORY_MAX_BYTES`].
    pub async fn sort<M: SearchMemory>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        known: Known,
        query: Query,
        by: &[SortBy],
    ) -> Result<Held<Vec<Uid>, M::Taken>, SearchError> {
        let sorted = self.sort_and_tell(store, memory, account, known, query, (by, false));
        let Held { answer, memory } = sorted.await?;
        Ok(Held {
            answer: answer.uids,
            memory,
        })
    }

    /// [`Search::sort`], with the highest MODSEQ of the messages it gives, each
    /// as it was when they were put in order.
    ///
    /// # Errors
    ///
    /// Those of [`Search::sort`].
    pub async fn sort_with_modseq<M: SearchMemory>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        known: Known,
        query: Query,
        by: &[SortBy],
    ) -> Result<Held<Sorted, M::Taken>, SearchError> {
        self.sort_and_tell(store, memory, account, known, query, (by, true))
            .await
    }

    /// Sorts by some keys, and reads the MODSEQs when it is to tell the highest.
    async fn sort_and_tell<M: SearchMemory>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        known: Known,
        query: Query,
        (by, tells_modseq): (&[SortBy], bool),
    ) -> Result<Held<Sorted, M::Taken>, SearchError> {
        self.in_time(async {
            let mailbox = known.mailbox;
            let matches = self.matches(store, memory, account, mailbox, query, as_they_are);
            let Matches {
                mut places,
                turn: _turn,
                mut found,
            } = matches.await?;
            known.keep(&mut found);
            let by = sort::once_each(by);
            let bytes = sort::memory_of(found.len(), &by).ok_or(SearchError::TooCostly)?;
            let taken = memory.take(bytes).await.ok_or(StoreError::Closed)?;
            keep_one(&mut places);
            let key = key_of(mailbox);
            let sorted = store.read_snapshot(DatabaseName::Account(account), move |snapshot| {
                let uids = sort::sorted(snapshot, key, &found, &by)?;
                let modseq = if tells_modseq {
                    highest_modseq(snapshot, key, found)?
                } else {
                    None
                };
                Ok(Held {
                    answer: Sorted { uids, modseq },
                    memory: taken,
                })
            });
            Ok(sorted.await?)
        })
        .await
    }

    /// The messages [`Search::find`] finds, by Conversation: two are in one if
    /// and only if they are in one that is stored.
    ///
    /// In it a message is below the one it answers. That is the first message
    /// of the Conversation its `In-Reply-To` names, then, while that one was
    /// not found, the one it answers itself. A message that leads to none is at
    /// the top, and so is the first one of those that answer one another in a
    /// circle. Messages below the same one, those at the top, and the
    /// Conversations, by the first message of each, are in the order of the
    /// date sent, then of the Mailbox.
    ///
    /// [`ThreadedMessage`] says how the answer is written. It has the turn, the
    /// time, the stop and the memory of [`Search::sort`], which are counted for
    /// every message of these Conversations, in whatever Mailbox it is.
    ///
    /// # Errors
    ///
    /// Those of [`Search::sort`].
    pub async fn thread<M: SearchMemory>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        known: Known,
        query: Query,
    ) -> Result<Held<Vec<ThreadedMessage>, M::Taken>, SearchError> {
        self.in_time(async {
            let mailbox = known.mailbox;
            let matches = self.matches(store, memory, account, mailbox, query, as_they_are);
            let Matches {
                mut places,
                turn: _turn,
                mut found,
            } = matches.await?;
            known.keep(&mut found);
            let name = DatabaseName::Account(account);
            let found = Arc::new(found);
            let counted = Arc::clone(&found);
            let extent = store
                .read_snapshot(name, move |snapshot| Extent::read(snapshot, &counted))
                .await?;
            let bytes = extent.memory(found.len()).ok_or(SearchError::TooCostly)?;
            let taken = memory.take(bytes).await.ok_or(StoreError::Closed)?;
            keep_one(&mut places);
            let threaded = store.read_snapshot(name, move |snapshot| {
                let answer = threaded(snapshot, extent, &found)?;
                Ok(Held {
                    answer,
                    memory: taken,
                })
            });
            Ok(threaded.await?)
        })
        .await
    }

    /// What `give` makes of the messages `query` finds, whose keys are in
    /// ascending order. The turn and the places of the search go on.
    async fn matches<M: SearchMemory, T: Send + 'static>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        mailbox: MailboxId,
        query: Query,
        give: Give<T>,
    ) -> Result<Matches<'_, T>, SearchError> {
        let words = check(&query)?;
        if query.searches_text() && build_of(store, account).await? != DerivedBuild::Done {
            return Err(SearchError::Unavailable);
        }
        let turn = self.turn_of(account).await;
        let name = DatabaseName::Account(account);
        let key = key_of(mailbox);
        let searches_text = query.searches_text();
        let per_place = self.messages_per_place;
        let size = store
            .read_snapshot(name, move |snapshot| {
                Size::read(snapshot, key, searches_text, per_place)
            })
            .await?;
        let places = self
            .places
            .acquire_many(places_of(size.in_mailbox, per_place))
            .await;
        let places = places.map_err(|_| StoreError::Closed)?;
        let memory = if searches_text {
            let bytes = index_memory(size.in_account, words, size.segments)
                .ok_or(SearchError::TooCostly)?;
            Some(memory.take(bytes).await.ok_or(StoreError::Closed)?)
        } else {
            None
        };
        // A statement ends a moment after its caller left, with its memory.
        let memory = Arc::new(memory);

        let query = Arc::new(query);
        let keys = header_keys(&query);
        let mut read = Arc::new(HeadersRead::new());
        loop {
            let (query, headers) = (Arc::clone(&query), Arc::clone(&read));
            let memory = Arc::clone(&memory);
            let found = store
                .read_snapshot(name, move |snapshot| {
                    let _memory = memory;
                    let found = find(snapshot, key, size.in_mailbox, &query, &headers)?;
                    Ok(match found {
                        Found::Messages(found) => Ok(give(snapshot, key, found)?),
                        Found::Headers(messages) => Err(messages),
                    })
                })
                .await?;
            let messages = match found {
                Ok(found) => {
                    return Ok(Matches {
                        places,
                        turn,
                        found,
                    });
                }
                Err(messages) => messages,
            };
            if read.len() + messages.len() > SEARCH_HEADERS_READ_MAX {
                return Err(SearchError::TooCostly);
            }
            let read = Arc::make_mut(&mut read);
            for key in messages {
                // One that is gone since is in no Mailbox the next time.
                let header = header_of(store, account, key).await?.unwrap_or_default();
                let holds = keys.iter().map(|key| holds(&header, key)).collect();
                read.insert(key, holds);
            }
        }
    }

    /// Runs a search until its deadline at most.
    async fn in_time<T>(
        &self,
        search: impl Future<Output = Result<T, SearchError>>,
    ) -> Result<T, SearchError> {
        timeout(self.deadline, search)
            .await
            .unwrap_or(Err(SearchError::TooCostly))
    }

    /// Waits until no other search of `account` runs.
    async fn turn_of(&self, account: AccountId) -> AccountTurn<'_> {
        let mut turn = AccountTurn {
            search: self,
            account,
            lock: None,
        };
        let lock = Arc::clone(self.lock_accounts().entry(account).or_default());
        turn.lock = Some(lock.lock_owned().await);
        turn
    }
}

/// The messages a search puts in order: those of a Mailbox its caller knows.
/// One that came since is as one that was not found: it could not be left out
/// of the Conversations afterwards.
#[derive(Clone, Copy, Debug)]
pub struct Known {
    /// The Mailbox.
    pub mailbox: MailboxId,
    /// The last of its messages the caller knows.
    pub last: Uid,
}

impl Known {
    /// Every message there is.
    pub fn all_of(mailbox: MailboxId) -> Self {
        Self {
            mailbox,
            last: Uid::MAX,
        }
    }

    /// Takes the others out of `found`, and gives their memory back: what is
    /// counted from here on is that of those that stay.
    fn keep(self, found: &mut Vec<Member>) {
        found.retain(|message| message.uid <= self.last.get());
        found.shrink_to_fit();
    }
}

/// An answer, with the memory it is counted in: that is given back when the
/// answer goes, or once its holder has other room for it.
#[derive(Debug)]
pub struct Held<T, M> {
    answer: T,
    memory: M,
}

impl<T, M> Held<T, M> {
    /// What `make` makes of the answer, in the same memory. It may take no more
    /// than the answer does.
    pub fn map<U>(self, make: impl FnOnce(&T) -> U) -> Held<U, M> {
        Held {
            answer: make(&self.answer),
            memory: self.memory,
        }
    }

    /// The answer, for a holder who has other room for it.
    pub fn into_answer(self) -> T {
        self.answer
    }
}

impl<T, M> Held<Option<T>, M> {
    /// The answer if there is one: the memory goes back when there is none.
    pub fn transpose(self) -> Option<Held<T, M>> {
        let Self { answer, memory } = self;
        answer.map(|answer| Held { answer, memory })
    }
}

impl<T, M> std::ops::Deref for Held<T, M> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.answer
    }
}

/// Messages in an order.
#[derive(Debug)]
pub struct Sorted {
    /// Their UIDs.
    pub uids: Vec<Uid>,
    /// The highest MODSEQ among them: none when there is no message.
    pub modseq: Option<u64>,
}

/// What a search found, with its places and its turn, which it gives back in
/// that order.
struct Matches<'a, T> {
    places: SemaphorePermit<'a>,
    turn: AccountTurn<'a>,
    found: T,
}

/// Gives back all `places` but one. They are for the messages of a large
/// Mailbox, and the memory of those that were found is counted with their
/// keys: so a long sort does not keep the other accounts waiting.
fn keep_one(places: &mut SemaphorePermit<'_>) {
    drop(places.split(places.num_permits() - 1));
}

fn key_of(mailbox: MailboxId) -> i64 {
    mailbox.allocated().get().cast_signed()
}

/// What a search makes of the messages found in a Mailbox, in the snapshot they
/// were found in.
type Give<T> = fn(&Snapshot<'_>, i64, Vec<Member>) -> Result<T, StoreError>;

fn as_they_are(_: &Snapshot<'_>, _: i64, found: Vec<Member>) -> Result<Vec<Member>, StoreError> {
    Ok(found)
}

/// A message that was found, in the twelve bytes of a `Member`: there may be
/// many.
#[derive(Clone, Copy)]
#[repr(Rust, packed(4))]
pub struct FoundMessage {
    modseq: u64,
    uid: Uid,
}

impl FoundMessage {
    /// Its UID.
    pub fn uid(&self) -> Uid {
        self.uid
    }

    /// The MODSEQ of its last change.
    pub fn modseq(&self) -> u64 {
        self.modseq
    }
}

/// Reads the index that has no more than that, whatever was found.
const MODSEQS: &str = "SELECT uid, modseq FROM memberships INDEXED BY memberships_by_modseq
     WHERE mailbox_id = ?1";

fn with_modseqs(
    snapshot: &Snapshot<'_>,
    mailbox: i64,
    mut found: Vec<Member>,
) -> Result<Vec<FoundMessage>, StoreError> {
    found.sort_unstable_by_key(|member| member.uid);
    let mut modseqs = snapshot.statement(MODSEQS)?;
    modseqs.each_row([mailbox], |row| {
        let uid: u32 = row.get(0)?;
        if let Ok(place) = found.binary_search_by_key(&uid, |member| member.uid) {
            // The key is not needed any more: no room is taken for another list.
            found[place].key = row.get(1)?;
        }
        Ok(())
    })?;
    let found = found.into_iter().filter_map(|member| {
        Some(FoundMessage {
            modseq: member.key.cast_unsigned(),
            uid: Uid::new(member.uid)?,
        })
    });
    Ok(found.collect())
}

/// The highest MODSEQ of those of `found` that are in the Mailbox still.
fn highest_modseq(
    snapshot: &Snapshot<'_>,
    mailbox: i64,
    mut found: Vec<Member>,
) -> Result<Option<u64>, StoreError> {
    found.sort_unstable_by_key(|member| member.uid);
    let mut highest: Option<i64> = None;
    let mut modseqs = snapshot.statement(MODSEQS)?;
    modseqs.each_row([mailbox], |row| {
        let uid: u32 = row.get(0)?;
        if found
            .binary_search_by_key(&uid, |member| member.uid)
            .is_ok()
        {
            highest = highest.max(row.get(1)?);
        }
        Ok(())
    })?;
    Ok(highest.map(i64::cast_unsigned))
}

fn uids_of(_: &Snapshot<'_>, _: i64, found: Vec<Member>) -> Result<Vec<Uid>, StoreError> {
    let mut uids = Vec::with_capacity(found.len());
    uids.extend(found.iter().filter_map(|member| Uid::new(member.uid)));
    uids.sort_unstable();
    Ok(uids)
}

/// The places a search in a Mailbox of so many `messages` takes, for the
/// memory it needs.
fn places_of(messages: usize, per_place: usize) -> u32 {
    let places = messages.div_ceil(per_place);
    u32::try_from(places.clamp(1, SEARCHES_AT_ONCE)).unwrap_or(u32::MAX)
}

/// How much there is to search.
#[derive(Clone, Copy, Debug)]
struct Size {
    /// The messages of the Mailbox at most.
    in_mailbox: usize,
    /// Those of the account at most.
    in_account: u64,
    /// The segments of the table of the index that has more of them.
    segments: u64,
}

impl Size {
    /// Reads it without a count that has to go through the messages, unless
    /// the Mailbox may be a large one: after an hour, each page a search reads
    /// is waited for.
    fn read(
        snapshot: &Snapshot<'_>,
        mailbox: i64,
        searches_text: bool,
        per_place: usize,
    ) -> Result<Self, StoreError> {
        let count = |count: i64| usize::try_from(count).unwrap_or(usize::MAX);
        let (mut in_mailbox, mut in_account, mut segments) = (0, 0, 0);
        let given = "SELECT uid_next - 1 FROM mailboxes WHERE id = ?1";
        snapshot.each_key(given, [mailbox], |given| in_mailbox = count(given))?;
        if in_mailbox > per_place {
            let there = "SELECT count(*) FROM memberships INDEXED BY memberships_by_date
                         WHERE mailbox_id = ?1";
            snapshot.each_key(there, [mailbox], |there| in_mailbox = count(there))?;
        }
        if searches_text {
            snapshot.each_key(MESSAGES_AT_MOST, [], |most| {
                in_account = most.max(0).cast_unsigned();
            })?;
            for index in [WORDS, PARTS] {
                let list = format!("SELECT block FROM {index}_data WHERE id = 10");
                snapshot.statement(&list)?.each_row([], |row| {
                    segments = Segments::count_in(&row.get::<_, Vec<u8>>(0)?).max(segments);
                    Ok(())
                })?;
            }
        }
        Ok(Self {
            in_mailbox,
            in_account,
            segments,
        })
    }
}

/// The memory the index takes for a search of an account of so many `messages`,
/// whose longest text has as many `words`, in as many `segments`: `None` when
/// the words alone take too much of what a search may have.
fn index_memory(messages: u64, words: usize, segments: u64) -> Option<u64> {
    let words = (words as u64)
        .saturating_mul(segments)
        .saturating_mul(SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT);
    let messages = messages.saturating_mul(SEARCH_INDEX_BYTES_PER_MESSAGE);
    let bytes = words.saturating_add(messages);
    (words <= SEARCH_INDEX_MEMORY_MAX_BYTES / 2).then(|| bytes.min(SEARCH_INDEX_MEMORY_MAX_BYTES))
}

/// Whether a header holds the text of `key`, or is there when the text is
/// empty. The case does not matter; an accent does, unlike in the index.
fn holds(header: &[u8], (name, text): &HeaderKey) -> bool {
    let folded = |text: &str| -> String { text.chars().flat_map(without_case).collect() };
    let searched = folded(text.as_str());
    header_texts(header, name.as_str())
        .iter()
        .any(|value| folded(&fold(value)).contains(&searched))
}

/// The start of a message up to the end of its header.
#[derive(Default)]
struct HeaderBytes {
    bytes: Vec<u8>,
    is_whole: bool,
}

/// Takes the bytes of a message, and refuses more once its header is whole:
/// the rest is then not even opened.
struct HeaderOnly(Arc<Mutex<HeaderBytes>>);

impl Write for HeaderOnly {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut header = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if header.is_whole {
            return Err(io::ErrorKind::Other.into());
        }
        // The empty line may begin in the bytes before.
        let from = header.bytes.len().saturating_sub(3);
        let room = MIME_HEADER_BLOCK_MAX_BYTES - header.bytes.len();
        let taken = bytes.len().min(room);
        header.bytes.extend_from_slice(&bytes[..taken]);
        let ends = |line: &[u8]| header.bytes[from..].windows(line.len()).any(|w| w == line);
        header.is_whole = taken == room || ends(b"\n\n") || ends(b"\n\r\n");
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The header of the message with this `key`, or `None` when it is gone.
async fn header_of(
    store: &Store,
    account: AccountId,
    key: i64,
) -> Result<Option<Vec<u8>>, StoreError> {
    let Some(id) = NonZeroU64::new(key.cast_unsigned()).map(MessageId::from_allocated) else {
        return Ok(None);
    };
    let header = Arc::new(Mutex::new(HeaderBytes::default()));
    let output = HeaderOnly(Arc::clone(&header));
    let opened = store.open_message_aside(account, id, output).await;
    let mut header = header.lock().unwrap_or_else(PoisonError::into_inner);
    match opened {
        Ok(None) => Ok(None),
        Err(error) if !header.is_whole => Err(error),
        _ => Ok(Some(std::mem::take(&mut header.bytes))),
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_store::test_families::create_test_account;
    use tabellarius_store::{MailboxOp, MailboxRole};
    use tabellarius_types::limits::{
        DELIVERY_SMALL_MEMORY_BYTES, SEARCH_TEXT_WORDS_MAX, STORE_READ_POOL_CONNECTIONS,
    };

    use super::*;
    use crate::sort::SortKey;
    use crate::support::{Site, Unbounded};

    #[test]
    fn a_search_in_a_large_mailbox_takes_more_places() {
        assert_eq!(places_of(0, 9), 1);
        assert_eq!(places_of(9, 9), 1);
        assert_eq!(places_of(10, 9), 2);
        assert_eq!(places_of(usize::MAX, 9), SEARCHES_AT_ONCE as u32);
    }

    #[test]
    fn a_long_text_takes_more_memory_and_too_much_of_it_is_refused() {
        let word = SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT;
        let most = SEARCH_INDEX_MEMORY_MAX_BYTES;
        let messages = 2 * SEARCH_INDEX_BYTES_PER_MESSAGE;
        assert_eq!(index_memory(2, 0, 5), Some(messages));
        assert_eq!(index_memory(2, 3, 5), Some(messages + 15 * word));
        assert_eq!(index_memory(u64::MAX, 1, 1), Some(most));
        let segments = most / 2 / word / SEARCH_TEXT_WORDS_MAX as u64;
        assert!(segments >= 16, "an index is seldom in one segment");
        assert!(index_memory(u64::MAX, SEARCH_TEXT_WORDS_MAX, segments).is_some());
        assert_eq!(index_memory(0, SEARCH_TEXT_WORDS_MAX, segments + 1), None);
        assert_eq!(index_memory(0, usize::MAX, u64::MAX), None);
    }

    #[test]
    fn the_bytes_of_a_message_are_taken_up_to_the_end_of_its_header() {
        for header in ["A: b\r\n\r\n", "A: b\n\n"] {
            let mail = format!("{header}body of the message");
            for piece in 1..mail.len() {
                let taken = Arc::new(Mutex::new(HeaderBytes::default()));
                let mut output = HeaderOnly(Arc::clone(&taken));
                let refused = mail
                    .as_bytes()
                    .chunks(piece)
                    .any(|bytes| output.write_all(bytes).is_err());
                let taken = taken.lock().expect("not poisoned");
                assert!(taken.is_whole);
                assert!(taken.bytes.starts_with(b"A: b"));
                let more = header.len().div_ceil(piece) < mail.len().div_ceil(piece);
                assert_eq!(refused, more, "{piece}");
            }
        }
        let taken = Arc::new(Mutex::new(HeaderBytes::default()));
        let mut output = HeaderOnly(Arc::clone(&taken));
        let long = vec![b'a'; MIME_HEADER_BLOCK_MAX_BYTES + 1];
        output.write_all(&long).expect("taken");
        assert!(output.write_all(b"a").is_err());
        assert_eq!(
            taken.lock().expect("not poisoned").bytes.len(),
            MIME_HEADER_BLOCK_MAX_BYTES
        );
    }

    /// The memory of the deliveries, of which the first who asks takes as much as
    /// a search may, and waits for it until it is told to go on.
    struct Holding {
        pool: Arc<Semaphore>,
        hold: Mutex<Option<Hold>>,
    }

    struct Hold {
        asks: tokio::sync::oneshot::Sender<()>,
        may_go_on: tokio::sync::oneshot::Receiver<()>,
    }

    impl SearchMemory for Holding {
        type Taken = tokio::sync::OwnedSemaphorePermit;

        async fn take(&self, bytes: u64) -> Option<Self::Taken> {
            let hold = self.hold.lock().expect("not poisoned").take();
            let bytes = if let Some(hold) = hold {
                hold.asks.send(()).expect("it is waited for");
                hold.may_go_on.await.expect("told to go on");
                SEARCH_INDEX_MEMORY_MAX_BYTES
            } else {
                bytes
            };
            let bytes = u32::try_from(bytes).expect("a share");
            Arc::clone(&self.pool).acquire_many_owned(bytes).await.ok()
        }
    }

    /// Longer than anything here takes on a busy machine.
    const A_MINUTE: Duration = Duration::from_secs(60);

    /// While the keys of a sort at the limit are read, or those of the
    /// Conversations: its account has no other search, others do. Its memory
    /// comes with the answer.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_ordering_at_the_limit_holds_its_memory_to_the_end_and_lets_others_search() {
        const MESSAGES: u32 = SEARCHES_AT_ONCE as u32 + 1;
        const MEMORY: usize = DELIVERY_SMALL_MEMORY_BYTES as usize;
        const SHARE: usize = SEARCH_INDEX_MEMORY_MAX_BYTES as usize;
        for is_sort in [true, false] {
            let mut site = Site::open(&format!("ordering-limit-{is_sort}")).await;
            let account = site.account;
            let trash = site.role(MailboxRole::Trash).await;
            for number in 1..=MESSAGES {
                site.add(trash, &format!("Subject: {number}\n\nbody")).await;
            }
            let other = AccountId::from_allocated(NonZeroU64::new(2).expect("not zero"));
            create_test_account(site.store(), other)
                .await
                .expect("created");
            site.account = other;
            site.submit(MailboxOp::create_role_mailboxes(2)).await;
            let inbox_of_other = site.inbox().await;
            site.add(inbox_of_other, "Subject: lunch\n\nbody").await;

            let search = Search {
                deadline: A_MINUTE,
                messages_per_place: 1,
                ..Search::new()
            };
            let (asks, asked) = tokio::sync::oneshot::channel();
            let (go_on, may_go_on) = tokio::sync::oneshot::channel();
            let memory = Holding {
                pool: Arc::new(Semaphore::new(MEMORY)),
                hold: Mutex::new(Some(Hold { asks, may_go_on })),
            };
            let store = site.store();
            let ordering = async {
                let (known, all) = (Known::all_of(trash), Query::all());
                if is_sort {
                    let by = [SortBy {
                        key: SortKey::Subject,
                        is_reversed: false,
                    }];
                    let sorted = search.sort(store, &memory, account, known, all, &by);
                    sorted.await.expect("sorted")
                } else {
                    let threads = search.thread(store, &memory, account, known, all).await;
                    let uids = |threads: &Vec<ThreadedMessage>| {
                        threads.iter().map(|message| message.uid).collect()
                    };
                    threads.expect("threaded").map(uids)
                }
            };
            let meanwhile = async {
                asked.await.expect("the memory is asked for");
                // With every connection that reads the account in use, the keys
                // are waited for.
                let mut readers = Vec::new();
                for _ in 0..STORE_READ_POOL_CONNECTIONS {
                    let (starts, started) = tokio::sync::oneshot::channel();
                    let (end, may_end) = std::sync::mpsc::channel::<()>();
                    let name = DatabaseName::Account(account);
                    let mut reader = Box::pin(store.read_snapshot(name, move |_| {
                        starts.send(()).expect("it is waited for");
                        may_end.recv_timeout(A_MINUTE).expect("told to end");
                        Ok(())
                    }));
                    tokio::select! {
                        _ = &mut reader => panic!("it ended"),
                        started = started => started.expect("it reads"),
                    }
                    readers.push((reader, end));
                }
                assert_eq!(search.places.available_permits(), 0);
                go_on.send(()).expect("it waits");
                timeout(A_MINUTE, async {
                    while search.places.available_permits() != SEARCHES_AT_ONCE - 1 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("it keeps one place");
                let turn = search.lock_accounts().get(&account).cloned();
                let turn = turn.expect("the account has a search");
                assert!(turn.try_lock().is_err(), "its turn is over");
                drop(turn);
                assert_eq!(memory.pool.available_permits(), MEMORY - SHARE);
                let text = Query::subject("lunch");
                let found = search.find(store, &memory, other, inbox_of_other, text);
                assert_eq!(found.await.expect("not refused").len(), 1);
                for (reader, end) in readers {
                    end.send(()).expect("it reads");
                    reader.await.expect("read");
                }
            };
            let (uids, ()) = tokio::join!(ordering, meanwhile);
            assert_eq!(
                *uids,
                (1..=MESSAGES).filter_map(Uid::new).collect::<Vec<_>>()
            );
            assert!(search.lock_accounts().is_empty());
            assert_eq!(search.places.available_permits(), SEARCHES_AT_ONCE);
            assert_eq!(memory.pool.available_permits(), MEMORY - SHARE);
            drop(uids);
            assert_eq!(memory.pool.available_permits(), MEMORY);
        }
    }

    /// What came since is not only left out: the room it was read into is given
    /// back.
    #[test]
    fn the_messages_a_caller_does_not_know_take_no_memory() {
        let mut found: Vec<_> = (1..=2_000)
            .map(|uid| Member {
                key: i64::from(uid),
                uid,
            })
            .collect();
        let known = Known {
            mailbox: MailboxId::from_allocated(NonZeroU64::MIN),
            last: Uid::new(3).expect("not zero"),
        };
        known.keep(&mut found);
        assert_eq!((found.len(), found.capacity()), (3, 3));
    }

    #[tokio::test]
    async fn a_sort_keeps_one_place_once_its_messages_are_counted() {
        let places = Semaphore::new(SEARCHES_AT_ONCE);
        for taken in [1, SEARCHES_AT_ONCE] {
            let mut taken = places.acquire_many(taken as u32).await.expect("open");
            keep_one(&mut taken);
            assert_eq!(places.available_permits(), SEARCHES_AT_ONCE - 1);
            drop(taken);
            assert_eq!(places.available_permits(), SEARCHES_AT_ONCE);
        }
    }

    /// Memory that is counted, and that is never there when it has none.
    struct Counted(Arc<Semaphore>);

    impl SearchMemory for Counted {
        type Taken = tokio::sync::OwnedSemaphorePermit;

        async fn take(&self, bytes: u64) -> Option<Self::Taken> {
            let bytes = u32::try_from(bytes).expect("little");
            Arc::clone(&self.0).acquire_many_owned(bytes).await.ok()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sort_that_ends_early_gives_back_its_turn_its_place_and_its_memory() {
        const BYTES: usize = 1 << 20;
        let site = Site::open("sort-turns").await;
        let inbox = site.inbox().await;
        site.add(inbox, "Subject: lunch\n\nbody").await;
        let search = Search::new();
        let by = SortKey::ALL.map(|key| SortBy {
            key,
            is_reversed: false,
        });
        let is_free = || {
            search.lock_accounts().is_empty()
                && search.places.available_permits() == SEARCHES_AT_ONCE
        };
        let (store, account) = (site.store(), site.account);
        let known = Known::all_of(inbox);
        let none = Counted(Arc::new(Semaphore::new(0)));
        let sorted = search.sort(store, &none, account, known, Query::all(), &by);
        assert!(matches!(sorted.await, Err(SearchError::TooCostly)));
        assert!(is_free());
        let threaded = search.thread(store, &none, account, known, Query::all());
        assert!(matches!(threaded.await, Err(SearchError::TooCostly)));
        assert!(is_free());

        // Callers that leave after each time their future is asked.
        let memory = Counted(Arc::new(Semaphore::new(BYTES)));
        for polls in 1..40 {
            let mut sort = std::pin::pin!(async {
                let sorted = search.sort(store, &memory, account, known, Query::all(), &by);
                assert_eq!(sorted.await.expect("sorted").len(), 1);
                let threaded = search.thread(store, &memory, account, known, Query::all());
                assert_eq!(threaded.await.expect("threaded").len(), 1);
            });
            let mut left = polls;
            std::future::poll_fn(|context| {
                left -= 1;
                match sort.as_mut().poll(context) {
                    std::task::Poll::Pending if left > 0 => std::task::Poll::Pending,
                    _ => std::task::Poll::Ready(()),
                }
            })
            .await;
        }
        assert!(is_free());
        // A statement that was stopped gives its memory back a moment later.
        let whole = memory.0.acquire_many(BYTES as u32);
        let whole = timeout(SEARCH_DEADLINE, whole).await;
        assert!(whole.expect("in time").is_ok());
    }

    /// One search of an account waits for the other, within its own deadline,
    /// and those of other accounts do not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_search_that_waits_too_long_is_stopped_and_leaves_no_trace() {
        let site = Site::open("search-turns").await;
        let inbox = site.inbox().await;
        site.add(inbox, "Subject: lunch\n\nbody").await;
        let search = Search::new();
        let find = || {
            search.find(
                site.store(),
                &Unbounded,
                site.account,
                inbox,
                Query::subject("lunch"),
            )
        };
        {
            let _other = search
                .turn_of(AccountId::from_allocated(NonZeroU64::MAX))
                .await;
            assert_eq!(find().await.expect("found").len(), 1);
            let _turn = search.turn_of(site.account).await;
            assert!(matches!(find().await, Err(SearchError::TooCostly)));
        }
        {
            let places = search.places.acquire_many(SEARCHES_AT_ONCE as u32).await;
            assert!(matches!(find().await, Err(SearchError::TooCostly)));
            drop(places);
        }
        assert_eq!(find().await.expect("found").len(), 1);
        assert!(search.lock_accounts().is_empty());
        assert_eq!(search.places.available_permits(), SEARCHES_AT_ONCE);
    }
}
