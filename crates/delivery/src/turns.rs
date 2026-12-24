//! How many messages are read at once, and the memory they hold together.
//! Each delivery takes its memory first and its place among the readers
//! second, always in that order: whoever has a place has all it needs to go
//! on.
//!
//! Messages that need much have a share of the memory and of the places of
//! their own, so that however many of them wait, a small one is read.

use std::sync::Arc;

use tabellarius_types::limits::{
    DELIVERIES_LARGE_READ_AT_ONCE, DELIVERIES_READ_AT_ONCE, DELIVERY_LARGE_MEMORY_BYTES,
    DELIVERY_SMALL_MEMORY_BYTES, DELIVERY_SMALL_NEED_MAX_BYTES, mime_read_memory_max_bytes,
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
pub(crate) struct Memory(OwnedSemaphorePermit);

impl Memory {
    /// Gives back what is counted beyond `bytes`.
    pub(crate) fn shrink_to(&mut self, bytes: usize) {
        let kept = units_of(bytes).map_or(usize::MAX, |units| units as usize);
        let excess = self.0.num_permits().saturating_sub(kept);
        drop(self.0.split(excess));
    }
}

/// A place among the messages that are read, sealed and synced.
pub(crate) struct Place {
    /// Of a large message: one of the places those may take.
    _of_large: Option<OwnedSemaphorePermit>,
    _place: OwnedSemaphorePermit,
}

pub(crate) struct Turns {
    small_memory: Arc<Semaphore>,
    large_memory: Arc<Semaphore>,
    large_places: Arc<Semaphore>,
    places: Arc<Semaphore>,
}

impl Turns {
    pub(crate) fn new() -> Self {
        let semaphore = |permits| Arc::new(Semaphore::new(permits));
        Self {
            small_memory: semaphore(SMALL_UNITS as usize),
            large_memory: semaphore(LARGE_UNITS as usize),
            large_places: semaphore(DELIVERIES_LARGE_READ_AT_ONCE),
            places: semaphore(DELIVERIES_READ_AT_ONCE),
        }
    }

    /// Waits until a message of `size` bytes may be read. One that takes
    /// more memory than there is for the large ones waits for all of it.
    /// `None` never comes: nothing closes the semaphores.
    pub(crate) async fn next(&self, size: usize) -> Option<(Memory, Place)> {
        let units = units_of(needed_for(size));
        let is_small = !is_large(size);
        let (share, most) = if is_small {
            (&self.small_memory, SMALL_UNITS)
        } else {
            (&self.large_memory, LARGE_UNITS)
        };
        let units = units.map_or(most, |units| units.min(most));
        let memory = Arc::clone(share).acquire_many_owned(units).await.ok()?;
        let of_large = if is_small {
            None
        } else {
            let place = Arc::clone(&self.large_places).acquire_owned().await;
            Some(place.ok()?)
        };
        let place = Arc::clone(&self.places).acquire_owned().await.ok()?;
        let place = Place {
            _of_large: of_large,
            _place: place,
        };
        Some((Memory(memory), place))
    }

    /// Waits until `bytes` of the memory of the small messages are free, without
    /// a place among those that are read. More than there is waits for all of
    /// it. `None` never comes, as for [`Turns::next`].
    pub(crate) async fn memory(&self, bytes: usize) -> Option<Memory> {
        let units = units_of(bytes).map_or(SMALL_UNITS, |units| units.min(SMALL_UNITS));
        let memory = Arc::clone(&self.small_memory).acquire_many_owned(units);
        memory.await.ok().map(Memory)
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
