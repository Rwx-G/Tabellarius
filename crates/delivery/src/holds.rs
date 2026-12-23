//! What the copies of the fan-out have in hand while they are made. A copy
//! that hangs keeps it until it ends, and nobody waits for it any more: no
//! other copy then waits for what it has either, nor hangs beside it.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tabellarius_queue::InboundId;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{FAN_OUT_COPIES_HELD_MAX, FAN_OUT_LARGE_COPIES_HELD_MAX};
use tokio::sync::watch;

/// What a copy takes in hand. It takes them in this order, but for an account
/// whose question is asked first and which it then lets go of, so no two
/// copies wait for each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Thing {
    /// One of the copies made at once.
    Copy,
    /// The body of a record, while it is read.
    Body(InboundId),
    /// One of the copies of large messages made at once.
    LargeCopy,
    /// An account, while it is read or written.
    Account(AccountId),
}

impl Thing {
    /// How many copies may have it in hand at once.
    fn most(self) -> usize {
        match self {
            Thing::Copy => FAN_OUT_COPIES_HELD_MAX,
            Thing::LargeCopy => FAN_OUT_LARGE_COPIES_HELD_MAX,
            Thing::Body(_) | Thing::Account(_) => 1,
        }
    }
}

/// Whether nobody waits for a copy any more.
type IsLeft = Arc<AtomicBool>;

/// The copies that have each thing in hand.
type Held = HashMap<Thing, Vec<IsLeft>>;

fn is_free(held: &Held, thing: Thing) -> bool {
    held.get(&thing)
        .is_none_or(|copies| copies.len() < thing.most())
}

fn are_all_left(held: &Held, thing: Thing) -> bool {
    held.get(&thing)
        .is_some_and(|copies| copies.iter().all(|is_left| is_left.load(Ordering::Relaxed)))
}

/// What is in hand now, all copies together.
pub(crate) struct Holds {
    held: watch::Sender<Held>,
}

impl Default for Holds {
    fn default() -> Self {
        Self {
            held: watch::Sender::new(Held::new()),
        }
    }
}

impl Holds {
    /// The hand of a copy that begins, and who waits for it.
    pub(crate) fn begin(self: &Arc<Self>) -> (Hand, Waiter) {
        let hand = Hand {
            holds: Arc::clone(self),
            is_left: IsLeft::default(),
        };
        (hand.clone(), Waiter(hand))
    }

    /// How many copies are being made.
    pub(crate) fn copies(&self) -> usize {
        self.held.borrow().get(&Thing::Copy).map_or(0, Vec::len)
    }
}

/// The hand of one copy.
#[derive(Clone)]
pub(crate) struct Hand {
    holds: Arc<Holds>,
    is_left: IsLeft,
}

impl Hand {
    /// Takes `thing` once it is free. `None` when every copy that has it in
    /// hand is one nobody waits for: this one would only join it.
    pub(crate) async fn take(&self, thing: Thing) -> Option<Hold> {
        let mut changes = self.holds.held.subscribe();
        loop {
            let mut is_taken = false;
            self.holds.held.send_if_modified(|held| {
                if is_free(held, thing) {
                    let copies = held.entry(thing).or_default();
                    copies.push(Arc::clone(&self.is_left));
                    is_taken = true;
                }
                // It frees nobody who waits.
                false
            });
            if is_taken {
                return Some(Hold {
                    hand: self.clone(),
                    thing,
                });
            }
            let may_go_on = |held: &Held| is_free(held, thing) || are_all_left(held, thing);
            let held = changes.wait_for(|held| may_go_on(held)).await.ok()?;
            if !is_free(&held, thing) {
                return None;
            }
        }
    }
}

/// Something a copy has in hand, until this is dropped.
pub(crate) struct Hold {
    hand: Hand,
    thing: Thing,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.hand.holds.held.send_modify(|held| {
            let Some(copies) = held.get_mut(&self.thing) else {
                return;
            };
            let own = copies
                .iter()
                .position(|is_left| Arc::ptr_eq(is_left, &self.hand.is_left));
            if let Some(own) = own {
                copies.swap_remove(own);
            }
            if copies.is_empty() {
                held.remove(&self.thing);
            }
        });
    }
}

/// Whoever waits for a copy. Once this is dropped, nobody does.
pub(crate) struct Waiter(Hand);

impl Drop for Waiter {
    fn drop(&mut self) {
        self.0.holds.held.send_modify(|_| {
            self.0.is_left.store(true, Ordering::Relaxed);
        });
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use tabellarius_types::id::AllocatedId;

    use super::*;
    use crate::flows::tests::{at_once, record};

    fn account() -> Thing {
        Thing::Account(AccountId::from_allocated(NonZeroU64::MIN))
    }

    #[test]
    fn so_many_copies_have_a_thing_in_hand() {
        for (thing, most) in [
            (Thing::Copy, FAN_OUT_COPIES_HELD_MAX),
            (Thing::LargeCopy, FAN_OUT_LARGE_COPIES_HELD_MAX),
            (account(), 1),
            (Thing::Body(record(1)), 1),
        ] {
            let holds = Arc::new(Holds::default());
            let copies: Vec<_> = (0..=most).map(|_| holds.begin()).collect();
            let mut held: Vec<_> = copies
                .iter()
                .map_while(|(hand, _)| at_once(hand.take(thing)))
                .collect();
            assert_eq!(held.len(), most, "{thing:?}");
            assert!(held.iter().all(Option::is_some));
            // Another record, or another account, is another thing.
            let other = Thing::Body(record(2));
            assert!(at_once(copies[most].0.take(other)).flatten().is_some());
            held.pop();
            assert!(at_once(copies[most].0.take(thing)).flatten().is_some());
        }
    }

    #[test]
    fn a_copy_waits_for_one_somebody_waits_for_and_for_no_other() {
        let mut context = Context::from_waker(Waker::noop());
        let holds = Arc::new(Holds::default());
        let ((one, waiter), (other, _other_waiter)) = (holds.begin(), holds.begin());
        let held = at_once(one.take(account())).flatten().expect("free");
        {
            let mut waits = pin!(other.take(account()));
            assert!(waits.as_mut().poll(&mut context).is_pending());
            drop(waiter);
            let left = waits.as_mut().poll(&mut context);
            assert!(matches!(left, Poll::Ready(None)));
        }
        assert!(matches!(at_once(other.take(account())), Some(None)));
        // It ends after all.
        drop(held);
        assert!(at_once(other.take(account())).flatten().is_some());

        let held = at_once(other.take(account())).flatten().expect("free");
        let (third, _third_waiter) = holds.begin();
        let mut waits = pin!(third.take(account()));
        assert!(waits.as_mut().poll(&mut context).is_pending());
        drop(held);
        let taken = waits.as_mut().poll(&mut context);
        assert!(matches!(taken, Poll::Ready(Some(_))));
    }

    /// One of them may end soon.
    #[test]
    fn a_copy_waits_while_one_of_several_is_waited_for() {
        let mut context = Context::from_waker(Waker::noop());
        let holds = Arc::new(Holds::default());
        let mut copies: Vec<_> = (0..FAN_OUT_COPIES_HELD_MAX)
            .map(|_| holds.begin())
            .collect();
        let _held: Vec<_> = copies
            .iter()
            .map(|(hand, _)| at_once(hand.take(Thing::Copy)).flatten().expect("free"))
            .collect();
        assert_eq!(holds.copies(), FAN_OUT_COPIES_HELD_MAX);
        let (next, _next_waiter) = holds.begin();
        let mut waits = pin!(next.take(Thing::Copy));
        while let Some((_, waiter)) = copies.pop() {
            assert!(waits.as_mut().poll(&mut context).is_pending());
            drop(waiter);
        }
        let left = waits.as_mut().poll(&mut context);
        assert!(matches!(left, Poll::Ready(None)));
    }
}
