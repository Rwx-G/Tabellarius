//! How many messages are read at once, and the memory they hold together.
//! Each delivery takes its memory first and its place among the readers
//! second, always in that order: whoever has a place has all it needs to go
//! on. A place is given back while the spam filter waits for an answer, and
//! another one taken after it, with the memory still held.
//!
//! Messages that need much have a share of the memory and of the places of
//! their own, so that however many of them wait, a small one is read.
//!
//! Among the small ones, those the spam filter judges hold their memory while
//! an answer is waited for. They have a share too, taken before the memory
//! itself, so that what waits for nobody always finds some.

use std::sync::Arc;

use tabellarius_spam::{Borrowed, Lender};
use tabellarius_types::limits::{
    CONTENT_KEPT_BYTES, DELIVERIES_LARGE_READ_AT_ONCE, DELIVERIES_READ_AT_ONCE,
    DELIVERY_JUDGED_MEMORY_BYTES, DELIVERY_LARGE_MEMORY_BYTES, DELIVERY_SMALL_MEMORY_BYTES,
    KEY_LOOKUPS_BYTES, is_large_delivery, mime_read_memory_max_bytes,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::large::{self, LargeMemory};

/// The bytes one permit of the memory stands for: a semaphore takes 32 bits
/// of them at once.
const UNIT_BYTES: usize = 1024;

/// The permits of `bytes` of memory.
const fn all_units(bytes: u64) -> u32 {
    let units = bytes / UNIT_BYTES as u64;
    assert!(units <= u32::MAX as u64 && units <= Semaphore::MAX_PERMITS as u64);
    units as u32
}

const SMALL_UNITS: u32 = all_units(DELIVERY_SMALL_MEMORY_BYTES);
const JUDGED_UNITS: u32 = all_units(DELIVERY_JUDGED_MEMORY_BYTES);
const CONTENT_UNITS: u32 = all_units(CONTENT_KEPT_BYTES);
const LARGE_UNITS: u32 = all_units(DELIVERY_LARGE_MEMORY_BYTES);

/// The permits `bytes` take, or `None` when there are more than 32 bits
/// count.
fn units_of(bytes: usize) -> Option<u32> {
    u32::try_from(bytes.div_ceil(UNIT_BYTES)).ok()
}

/// The memory a message of `size` bytes needs while it is read.
fn needed_for(size: usize) -> usize {
    size.saturating_add(mime_read_memory_max_bytes(size))
}

/// Whether a message of `size` bytes is one of the large ones, which have a
/// share of their own.
pub(crate) fn is_large(size: usize) -> bool {
    is_large_delivery(size)
}

/// Memory counted for a message, given back when it is dropped.
pub(crate) enum Memory {
    /// Of the small messages.
    Small {
        taken: OwnedSemaphorePermit,
        /// As much of the share of those that hold it long, for one of them.
        of_share: Option<OwnedSemaphorePermit>,
    },
    /// Of the large ones.
    Large(large::Share),
}

impl Memory {
    /// Gives back what is counted beyond `bytes`.
    pub(crate) fn shrink_to(&mut self, bytes: usize) {
        let units = match self {
            Self::Small { taken, .. } => taken.num_permits(),
            Self::Large(share) => share.units() as usize,
        };
        let kept = units_of(bytes).map_or(usize::MAX, |units| units as usize);
        let excess = units.saturating_sub(kept);
        drop(self.split(excess));
    }

    /// Gives back what is counted beyond `bytes` and `apart`, and counts
    /// `apart` on its own.
    pub(crate) fn split_to(&mut self, bytes: usize, apart: usize) -> Option<Memory> {
        self.shrink_to(bytes.saturating_add(apart));
        self.split(units_of(apart)? as usize)
    }

    fn split(&mut self, units: usize) -> Option<Memory> {
        Some(match self {
            Self::Small { taken, of_share } => Self::Small {
                taken: taken.split(units)?,
                of_share: match of_share {
                    Some(share) => Some(share.split(units)?),
                    None => None,
                },
            },
            Self::Large(share) => Self::Large(share.split(u32::try_from(units).ok()?)?),
        })
    }
}

/// A place among the messages that are read, sealed and synced.
pub(crate) struct Place {
    /// Of a large message: one of the places those may take.
    _of_large: Option<OwnedSemaphorePermit>,
    _place: OwnedSemaphorePermit,
}

/// What the layers of the spam filter borrow: of the memory of the small
/// messages, in the share of those that are judged.
struct Loans {
    judged_memory: Arc<Semaphore>,
    small_memory: Arc<Semaphore>,
}

impl Lender for Loans {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        let units = units_of(bytes)?;
        let at_once = |share: &Arc<Semaphore>| Arc::clone(share).try_acquire_many_owned(units);
        let of_share = Some(at_once(&self.judged_memory).ok()?);
        let taken = at_once(&self.small_memory).ok()?;
        Some(Borrowed::new(Memory::Small { taken, of_share }))
    }
}

pub(crate) struct Turns {
    judged_memory: Arc<Semaphore>,
    /// The part of the memory of the small messages that is kept for the answers
    /// of the Content origin.
    content_memory: Arc<Semaphore>,
    small_memory: Arc<Semaphore>,
    large_memory: Arc<LargeMemory>,
    large_places: Arc<Semaphore>,
    places: Arc<Semaphore>,
}

impl Turns {
    pub(crate) fn new() -> Self {
        let semaphore = |permits| Arc::new(Semaphore::new(permits));
        Self {
            judged_memory: semaphore(JUDGED_UNITS as usize),
            content_memory: semaphore(CONTENT_UNITS as usize),
            small_memory: semaphore(SMALL_UNITS as usize),
            large_memory: LargeMemory::new(LARGE_UNITS),
            large_places: semaphore(DELIVERIES_LARGE_READ_AT_ONCE),
            places: semaphore(DELIVERIES_READ_AT_ONCE),
        }
    }

    pub(crate) fn lender(&self) -> Arc<dyn Lender> {
        Arc::new(Loans {
            judged_memory: Arc::clone(&self.judged_memory),
            small_memory: Arc::clone(&self.small_memory),
        })
    }

    /// Waits until a message of `size` bytes may be read. One that takes
    /// more memory than there is for the large ones waits for all of it.
    /// `None` never comes: nothing closes the semaphores.
    pub(crate) async fn next(&self, size: usize) -> Option<(Memory, Place)> {
        self.turn(size, false).await
    }

    /// The same, for a message the spam filter judges.
    pub(crate) async fn next_judged(&self, size: usize) -> Option<(Memory, Place)> {
        self.turn(size, true).await
    }

    async fn turn(&self, size: usize, is_judged: bool) -> Option<(Memory, Place)> {
        let mut needed = needed_for(size);
        if is_judged && !is_large(size) {
            // Reading a short message takes less than what is kept for the layers.
            needed += KEY_LOOKUPS_BYTES;
        }
        let units = units_of(needed);
        let memory = if is_large(size) {
            let units = units.unwrap_or(LARGE_UNITS);
            Memory::Large(self.large_memory.message(units).await?)
        } else {
            let units = units.map_or(SMALL_UNITS, |units| units.min(SMALL_UNITS));
            let of_share = if is_judged {
                let share = Arc::clone(&self.judged_memory).acquire_many_owned(units);
                Some(share.await.ok()?)
            } else {
                None
            };
            let taken = Arc::clone(&self.small_memory).acquire_many_owned(units);
            let taken = taken.await.ok()?;
            Memory::Small { taken, of_share }
        };
        Some((memory, self.place(size).await?))
    }

    /// Waits for a place for a message of `size` bytes whose memory is
    /// counted already. `None` never comes, as for [`Turns::next`].
    pub(crate) async fn place(&self, size: usize) -> Option<Place> {
        let of_large = if !is_large(size) {
            None
        } else {
            let place = Arc::clone(&self.large_places).acquire_owned().await;
            Some(place.ok()?)
        };
        let place = Arc::clone(&self.places).acquire_owned().await.ok()?;
        Some(Place {
            _of_large: of_large,
            _place: place,
        })
    }

    /// Waits until `bytes` of the memory of the small messages are free, without
    /// a place among those that are read. More than there is waits for all of
    /// it. `None` never comes, as for [`Turns::next`].
    pub(crate) async fn memory(&self, bytes: usize) -> Option<Memory> {
        let units = units_of(bytes).map_or(SMALL_UNITS, |units| units.min(SMALL_UNITS));
        let memory = Arc::clone(&self.small_memory).acquire_many_owned(units);
        let taken = memory.await.ok()?;
        Some(Memory::Small {
            taken,
            of_share: None,
        })
    }

    /// The same for an answer of the Content origin, which may hold it long. It
    /// is in the part kept for them, which no message takes, or in the share of
    /// the messages that are judged, so that what waits for nobody still finds
    /// some.
    pub(crate) async fn memory_for_long(&self, bytes: usize) -> Option<Memory> {
        let units = units_of(bytes).map_or(JUDGED_UNITS, |units| units.min(JUDGED_UNITS));
        let share = tokio::select! {
            biased;
            kept = Arc::clone(&self.content_memory).acquire_many_owned(units) => kept,
            judged = Arc::clone(&self.judged_memory).acquire_many_owned(units) => judged,
        };
        let of_share = Some(share.ok()?);
        let taken = Arc::clone(&self.small_memory).acquire_many_owned(units);
        let taken = taken.await.ok()?;
        Some(Memory::Small { taken, of_share })
    }

    /// `bytes` of the memory of the large messages for the page of a message,
    /// when they are free and nobody waits for them.
    pub(crate) fn page_memory_now(&self, bytes: usize) -> Option<Memory> {
        let share = self.large_memory.page_now(units_of(bytes)?);
        share.map(Memory::Large)
    }

    /// Waits for the turn of a page among the large messages: see
    /// [`LargeMemory`]. `None` never comes, as for [`Turns::next`].
    pub(crate) async fn page_memory(&self, bytes: usize) -> Option<Memory> {
        let units = units_of(bytes).unwrap_or(LARGE_UNITS);
        self.large_memory.page(units).await.map(Memory::Large)
    }

    pub(crate) fn places_in_use(&self) -> usize {
        DELIVERIES_READ_AT_ONCE - self.places.available_permits()
    }

    pub(crate) fn memory_in_use(&self) -> u64 {
        let free = self.small_memory.available_permits() + self.large_memory.free() as usize;
        ((SMALL_UNITS + LARGE_UNITS) as usize - free) as u64 * UNIT_BYTES as u64
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::task::{Context, Poll, Waker};

    use tabellarius_types::limits::{
        CONTENT_FILE_BYTES, CONTENT_FILE_START_BYTES, CONTENT_PAGE_BYTES, CONTENT_PAGES_AT_ONCE,
        CONTENT_SENT_MAX, DELIVERY_MEMORY_BYTES, MESSAGE_SIZE_MAX_DEFAULT_BYTES,
        SEARCH_INDEX_MEMORY_MAX_BYTES,
    };

    use super::*;
    use crate::flows::tests::at_once;

    fn turn(turns: &Turns, size: usize) -> Option<(Memory, Place)> {
        at_once(turns.next(size)).flatten()
    }

    /// The size of the largest small message.
    pub(crate) fn largest_small() -> usize {
        (0..MESSAGE_SIZE_MAX_DEFAULT_BYTES)
            .rev()
            .find(|size| !is_large(*size))
            .expect("an empty message is small")
    }

    #[test]
    fn so_many_small_messages_are_read_at_once() {
        let turns = Turns::new();
        let size = largest_small();
        assert!(size > 200_000, "{size}: most mail is small");
        let mut held: Vec<_> = (0..DELIVERIES_READ_AT_ONCE)
            .map(|_| turn(&turns, size).expect("a turn"))
            .collect();
        assert!(turn(&turns, 1).is_none());
        held.pop();
        assert!(turn(&turns, 1).is_some());
        // The memory of one that was read, not its place, is held until its
        // commit.
        let (mut memory, place) = held.pop().expect("one");
        memory.shrink_to(size);
        drop(place);
        assert!(turn(&turns, 1).is_some(), "memory is left");
    }

    #[test]
    fn what_is_counted_apart_is_given_back_alone() {
        let turns = Turns::new();
        let (mut memory, _place) = turn(&turns, 1).expect("a turn");
        let apart = memory.split_to(3 * UNIT_BYTES, 2 * UNIT_BYTES);
        assert_eq!(turns.memory_in_use(), 5 * UNIT_BYTES as u64);
        drop(memory);
        assert_eq!(turns.memory_in_use(), 2 * UNIT_BYTES as u64);
        drop(apart);
        assert_eq!(turns.memory_in_use(), 0);
    }

    /// Whatever the large ones hold and wait for.
    #[test]
    fn large_messages_do_not_keep_a_small_one_waiting() {
        for size in [largest_small() + 1, 900_000, MESSAGE_SIZE_MAX_DEFAULT_BYTES] {
            let turns = Turns::new();
            let context = &mut Context::from_waker(Waker::noop());
            let mut large: Vec<_> = (0..2 * DELIVERIES_READ_AT_ONCE)
                .map(|_| Box::pin(turns.next(size)))
                .collect();
            let held: Vec<_> = large
                .iter_mut()
                .filter_map(|turn| match turn.as_mut().poll(context) {
                    Poll::Ready(turn) => turn,
                    Poll::Pending => None,
                })
                .collect();
            assert!(!held.is_empty() && held.len() <= DELIVERIES_LARGE_READ_AT_ONCE);
            let small: Vec<_> = (0..DELIVERIES_READ_AT_ONCE - held.len())
                .map(|_| turn(&turns, largest_small()).expect("a turn"))
                .collect();
            assert!(!small.is_empty());
        }
    }

    /// A search and a message a client appends wait for no answer of the spam
    /// filter.
    #[test]
    fn the_messages_that_are_judged_leave_room_to_the_others() {
        let turns = Turns::new();
        let judged = |size| at_once(turns.next_judged(size)).flatten();
        let mut held = Vec::new();
        while let Some((mut memory, place)) = judged(75_000) {
            drop(place);
            memory.shrink_to(600_000 + KEY_LOOKUPS_BYTES);
            held.push(memory);
        }
        assert!(held.len() > 50, "{} wait at once", held.len());
        let left = DELIVERY_SMALL_MEMORY_BYTES - DELIVERY_JUDGED_MEMORY_BYTES;
        assert!(turns.memory_in_use() <= DELIVERY_JUDGED_MEMORY_BYTES);
        let search = at_once(turns.memory(left as usize)).flatten();
        drop(search.expect("a search has its memory"));
        drop(turn(&turns, largest_small()).expect("a message is appended"));
        held.clear();
        assert_eq!(turns.memory_in_use(), 0);
        assert!(judged(largest_small()).is_some(), "their share is back");
    }

    #[test]
    fn a_layer_borrows_what_is_free_and_never_waits() {
        let turns = Turns::new();
        let lender = turns.lender();
        let all = DELIVERY_JUDGED_MEMORY_BYTES as usize;
        assert!(lender.lend(all + 1).is_none());
        let borrowed = lender.lend(all - 1).expect("free");
        assert_eq!(turns.memory_in_use(), DELIVERY_JUDGED_MEMORY_BYTES);
        assert!(lender.lend(1).is_none());
        drop(borrowed);
        // One that finds no memory keeps nothing of the share.
        let search = at_once(turns.memory(DELIVERY_SMALL_MEMORY_BYTES as usize)).flatten();
        assert!(lender.lend(all).is_none());
        drop(search);
        assert!(lender.lend(all).is_some());
        assert_eq!(turns.memory_in_use(), 0);
    }

    /// The most a search takes leaves room for small messages, and it waits for
    /// those that have it all.
    #[test]
    fn a_search_shares_the_memory_of_the_small_messages() {
        let turns = Turns::new();
        let most = SEARCH_INDEX_MEMORY_MAX_BYTES as usize;
        let search = at_once(turns.memory(most)).flatten().expect("free");
        assert_eq!(turns.memory_in_use(), SEARCH_INDEX_MEMORY_MAX_BYTES);
        assert_eq!(turns.places_in_use(), 0);
        let small = turn(&turns, largest_small()).expect("a turn beside a search");
        drop(small);
        let other = at_once(turns.memory(most))
            .flatten()
            .expect("the other half");
        assert!(turn(&turns, 1).is_none());
        assert!(at_once(turns.memory(1)).is_none());
        drop((search, other));
        assert_eq!(turns.memory_in_use(), 0);
        assert!(at_once(turns.memory(usize::MAX)).flatten().is_some());
    }

    /// A page of a message is cleaned beside small messages. It never comes
    /// before a large one that waits, however little that one still needs.
    #[test]
    fn a_page_leaves_the_memory_of_the_large_messages_to_those_that_wait() {
        let turns = Turns::new();
        let context = &mut Context::from_waker(Waker::noop());
        let bytes = CONTENT_PAGE_BYTES as usize;
        let mut pages: Vec<_> = (0..CONTENT_PAGES_AT_ONCE)
            .map(|_| turns.page_memory_now(bytes).expect("free"))
            .collect();
        assert!(turns.page_memory_now(bytes).is_none());
        assert!(turn(&turns, largest_small()).is_some());
        let mut large = Box::pin(turns.next(MESSAGE_SIZE_MAX_DEFAULT_BYTES));
        assert!(large.as_mut().poll(context).is_pending());
        pages.pop();
        assert!(large.as_mut().poll(context).is_pending());
        assert!(turns.page_memory_now(1).is_none(), "one waits");
        pages.clear();
        let Poll::Ready(Some(large)) = large.as_mut().poll(context) else {
            panic!("the pages are made");
        };
        assert!(turns.page_memory_now(bytes).is_none());
        let mut page = Box::pin(turns.page_memory(bytes));
        assert!(page.as_mut().poll(context).is_pending());
        drop(large);
        assert!(page.as_mut().poll(context).is_ready());
        drop(page);
        assert!(turns.page_memory_now(bytes).is_some());
        assert_eq!(turns.memory_in_use(), 0);
    }

    /// However many of them wait for an answer of the spam filter.
    #[test]
    fn the_messages_that_are_judged_leave_room_to_what_is_read() {
        let turns = Turns::new();
        let mut judged = Vec::new();
        for size in [largest_small(), 1] {
            while let Some((memory, _)) = at_once(turns.next_judged(size)).flatten() {
                judged.push(memory);
            }
        }
        let start = (CONTENT_FILE_BYTES + CONTENT_FILE_START_BYTES) as usize;
        let mut answers = Vec::new();
        while let Some(mut memory) = at_once(turns.memory_for_long(start)).flatten() {
            memory.shrink_to(CONTENT_FILE_BYTES as usize);
            answers.push(memory);
        }
        assert!(answers.len() > CONTENT_SENT_MAX / 3, "{}", answers.len());
        judged.clear();
        assert!(at_once(turns.memory_for_long(start)).flatten().is_some());
    }

    /// Every answer that is read without an end leaves room to a message of
    /// each kind, and all of their own to those that wait for nobody.
    #[test]
    fn what_is_held_for_long_leaves_room_to_the_mail() {
        let turns = Turns::new();
        let held: Vec<_> = (0..CONTENT_SENT_MAX)
            .map(|_| at_once(turns.memory_for_long(CONTENT_FILE_BYTES as usize)))
            .map(|memory| memory.flatten().expect("free"))
            .collect();
        let of_all = CONTENT_SENT_MAX as u64 * CONTENT_FILE_BYTES;
        assert_eq!(turns.memory_in_use(), of_all);
        assert!(turn(&turns, MESSAGE_SIZE_MAX_DEFAULT_BYTES).is_some());
        let judged = |size| at_once(turns.next_judged(size)).flatten();
        let mut others = Vec::new();
        for size in [largest_small(), 1] {
            while let Some((memory, _)) = judged(size) {
                others.push(memory);
            }
        }
        assert!(others.len() > 1, "messages are judged");
        assert!(turn(&turns, largest_small()).is_some(), "one is appended");
        drop((others, held));
        assert_eq!(turns.memory_in_use(), 0);
    }

    #[test]
    fn the_messages_hold_no_more_memory_than_there_is() {
        let turns = Turns::new();
        let size = MESSAGE_SIZE_MAX_DEFAULT_BYTES;
        let (mut memory, _place) = turn(&turns, size).expect("a turn");
        assert!(turns.memory_in_use() <= DELIVERY_LARGE_MEMORY_BYTES);
        assert!(turn(&turns, size).is_none(), "two do not fit");
        memory.shrink_to(size);
        let left = turns.memory_in_use();
        assert!((size as u64..size as u64 + UNIT_BYTES as u64).contains(&left));
        assert!(turn(&turns, 900_000).is_some(), "it was read");
        drop(memory);
        assert_eq!(turns.memory_in_use(), 0);
    }

    #[test]
    fn a_message_larger_than_the_memory_is_the_only_large_one() {
        let turns = Turns::new();
        let (mut memory, place) = turn(&turns, usize::MAX).expect("a turn");
        assert_eq!(turns.memory_in_use(), DELIVERY_LARGE_MEMORY_BYTES);
        memory.shrink_to(usize::MAX);
        assert_eq!(turns.memory_in_use(), DELIVERY_LARGE_MEMORY_BYTES);
        drop(place);
        assert!(turn(&turns, 900_000).is_none());
        let small = turn(&turns, 0).expect("a turn");
        assert!(turns.memory_in_use() <= DELIVERY_MEMORY_BYTES);
        drop((memory, small));
        assert_eq!(turns.memory_in_use(), 0);
    }
}
