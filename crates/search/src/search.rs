//! The searches: how many run, for how long, and what they read.

use std::collections::HashMap;
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};

use tabellarius_mime::header_texts;
use tabellarius_query::{Query, Uid, fold};
use tabellarius_store::{DatabaseName, DerivedBuild, Snapshot, Store, StoreError};
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId, MessageId};
use tabellarius_types::limits::{
    MIME_HEADER_BLOCK_MAX_BYTES, SEARCH_DEADLINE, SEARCH_HEADERS_READ_MAX,
    SEARCH_INDEX_BYTES_PER_MESSAGE, SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT,
    SEARCH_INDEX_MEMORY_MAX_BYTES, SEARCH_MESSAGES_PER_PLACE, SEARCHES_AT_ONCE,
};
use tokio::sync::{OwnedMutexGuard, Semaphore};
use tokio::time::timeout;

use crate::evaluation::{Found, HeaderKey, HeadersRead, find, header_keys};
use crate::family::{PARTS, WORDS};
use crate::merge::MESSAGES_AT_MOST;
use crate::segments::Segments;
use crate::terms::check;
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
    /// index of many segments.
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

/// Who counts the memory the index takes for a search: the deliveries, which
/// then hold less at the same time.
pub trait SearchMemory: Send + Sync {
    /// Memory in use, given back when it is dropped.
    type Taken: Send + Sync + 'static;

    /// Waits until a search may take `bytes`. `None` when the server stops.
    fn take(&self, bytes: u64) -> impl Future<Output = Option<Self::Taken>> + Send;
}

/// The searches of the server: one, so that its bounds hold for all of them.
pub struct Search {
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
        timeout(
            SEARCH_DEADLINE,
            self.run(store, memory, account, mailbox, query),
        )
        .await
        .unwrap_or(Err(SearchError::TooCostly))
    }

    async fn run<M: SearchMemory>(
        &self,
        store: &Store,
        memory: &M,
        account: AccountId,
        mailbox: MailboxId,
        query: Query,
    ) -> Result<Vec<Uid>, SearchError> {
        let words = check(&query)?;
        if query.searches_text() && build_of(store, account).await? != DerivedBuild::Done {
            return Err(SearchError::Unavailable);
        }
        let _turn = self.turn_of(account).await;
        let name = DatabaseName::Account(account);
        let key = mailbox.allocated().get().cast_signed();
        let searches_text = query.searches_text();
        let size = store
            .read_snapshot(name, move |snapshot| {
                Size::read(snapshot, key, searches_text)
            })
            .await?;
        let _places = self.places.acquire_many(places_of(size.in_mailbox)).await;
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
                    find(snapshot, mailbox, size.in_mailbox, &query, &headers)
                })
                .await?;
            let messages = match found {
                Found::Uids(uids) => return Ok(uids),
                Found::Headers(messages) => messages,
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

/// The places a search in a Mailbox of so many `messages` takes, for the
/// memory it needs.
fn places_of(messages: usize) -> u32 {
    let places = messages.div_ceil(SEARCH_MESSAGES_PER_PLACE);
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
    ) -> Result<Self, StoreError> {
        let count = |count: i64| usize::try_from(count).unwrap_or(usize::MAX);
        let (mut in_mailbox, mut in_account, mut segments) = (0, 0, 0);
        let given = "SELECT uid_next - 1 FROM mailboxes WHERE id = ?1";
        snapshot.each_key(given, [mailbox], |given| in_mailbox = count(given))?;
        if in_mailbox > SEARCH_MESSAGES_PER_PLACE {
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
    let searched = text.as_str().to_lowercase();
    header_texts(header, name.as_str())
        .iter()
        .any(|value| fold(value).to_lowercase().contains(&searched))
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
    use tabellarius_types::limits::SEARCH_TEXT_WORDS_MAX;

    use super::*;
    use crate::support::{Site, Unbounded};

    #[test]
    fn a_search_in_a_large_mailbox_takes_more_places() {
        assert_eq!(places_of(0), 1);
        assert_eq!(places_of(SEARCH_MESSAGES_PER_PLACE), 1);
        assert_eq!(places_of(SEARCH_MESSAGES_PER_PLACE + 1), 2);
        assert_eq!(places_of(usize::MAX), SEARCHES_AT_ONCE as u32);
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
