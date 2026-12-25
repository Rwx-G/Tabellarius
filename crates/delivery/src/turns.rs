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
    DELIVERIES_LARGE_READ_AT_ONCE, DELIVERIES_READ_AT_ONCE, DELIVERY_JUDGED_MEMORY_BYTES,
    DELIVERY_LARGE_MEMORY_BYTES, DELIVERY_SMALL_MEMORY_BYTES, DELIVERY_SMALL_NEED_MAX_BYTES,
    mime_read_memory_max_bytes,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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
    needed_for(size) as u64 > DELIVERY_SMALL_NEED_MAX_BYTES
}

/// Memory counted for a message, given back when it is dropped.
pub(crate) struct Memory {
    taken: OwnedSemaphorePermit,
    /// As much of the share of the small messages that are judged, for one.
    of_judged: Option<OwnedSemaphorePermit>,
}

impl Memory {
    /// Gives back what is counted beyond `bytes`.
    pub(crate) fn shrink_to(&mut self, bytes: usize) {
        let kept = units_of(bytes).map_or(usize::MAX, |units| units as usize);
        let excess = self.taken.num_permits().saturating_sub(kept);
        drop(self.split(excess));
    }

    /// Gives back what is counted beyond `bytes` and `apart`, and counts
    /// `apart` on its own.
    pub(crate) fn split_to(&mut self, bytes: usize, apart: usize) -> Option<Memory> {
        self.shrink_to(bytes.saturating_add(apart));
        self.split(units_of(apart)? as usize)
    }

    fn split(&mut self, units: usize) -> Option<Memory> {
        Some(Memory {
            taken: self.taken.split(units)?,
            of_judged: match &mut self.of_judged {
                Some(share) => Some(share.split(units)?),
                None => None,
            },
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
        let of_judged = Some(at_once(&self.judged_memory).ok()?);
        let taken = at_once(&self.small_memory).ok()?;
        Some(Borrowed::new(Memory { taken, of_judged }))
    }
}

pub(crate) struct Turns {
    judged_memory: Arc<Semaphore>,
    small_memory: Arc<Semaphore>,
    large_memory: Arc<Semaphore>,
    large_places: Arc<Semaphore>,
    places: Arc<Semaphore>,
}

impl Turns {
    pub(crate) fn new() -> Self {
        let semaphore = |permits| Arc::new(Semaphore::new(permits));
        Self {
            judged_memory: semaphore(JUDGED_UNITS as usize),
            small_memory: semaphore(SMALL_UNITS as usize),
            large_memory: semaphore(LARGE_UNITS as usize),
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
        let units = units_of(needed_for(size));
        let is_small = !is_large(size);
        let (share, most) = if is_small {
            (&self.small_memory, SMALL_UNITS)
        } else {
            (&self.large_memory, LARGE_UNITS)
        };
        let units = units.map_or(most, |units| units.min(most));
        let of_judged = if is_judged && is_small {
            let share = Arc::clone(&self.judged_memory).acquire_many_owned(units);
            Some(share.await.ok()?)
        } else {
            None
        };
        let taken = Arc::clone(share).acquire_many_owned(units).await.ok()?;
        let memory = Memory { taken, of_judged };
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
        Some(Memory {
            taken,
            of_judged: None,
        })
    }

    pub(crate) fn places_in_use(&self) -> usize {
        DELIVERIES_READ_AT_ONCE - self.places.available_permits()
    }

    pub(crate) fn memory_in_use(&self) -> u64 {
        let free = self.small_memory.available_permits() + self.large_memory.available_permits();
        ((SMALL_UNITS + LARGE_UNITS) as usize - free) as u64 * UNIT_BYTES as u64
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use tabellarius_types::limits::{
        DELIVERY_MEMORY_BYTES, MESSAGE_SIZE_MAX_DEFAULT_BYTES, SEARCH_INDEX_MEMORY_MAX_BYTES,
    };

    use super::*;
    use crate::flows::tests::at_once;

    fn turn(turns: &Turns, size: usize) -> Option<(Memory, Place)> {
        at_once(turns.next(size)).flatten()
    }

    /// The size of the largest small message.
    fn largest_small() -> usize {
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
            memory.shrink_to(600_000);
            held.push(memory);
        }
        assert!(held.len() > 90, "{} wait at once", held.len());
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
