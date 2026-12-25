//! The memory of the large messages, which making the page of a message takes
//! too. The messages come first, one after the other. A page takes what is free
//! while nobody waits, and otherwise waits for a turn of its own:
//!
//! - One page at a time has it, so a message never waits for two of them in a
//!   row: once a page went before it, it goes before the next one.
//! - A page that no message would make room for anyway goes on: what the first
//!   message needs may be held by others while they are judged.
//! - No message is let in before the page whose turn it is. When that page gives
//!   up, those that waited behind it go first.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tabellarius_types::limits::CONTENT_PAGES_AT_ONCE;
use tokio::sync::oneshot;

/// Who takes memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taker {
    Message,
    Page,
}

struct Waiting {
    units: u32,
    turn: oneshot::Sender<Share>,
}

struct State {
    free: u32,
    of_pages: u32,
    /// The pages that have some.
    pages: usize,
    messages_waiting: VecDeque<Waiting>,
    pages_waiting: VecDeque<Waiting>,
    /// The messages that go before the next page.
    messages_due: usize,
}

pub(crate) struct LargeMemory {
    units: u32,
    state: Mutex<State>,
}

/// Units of the memory, given back when it is dropped.
pub(crate) struct Share {
    units: u32,
    taker: Taker,
    /// Whether giving it back ends the turn of a page.
    is_whole: bool,
    memory: Arc<LargeMemory>,
}

impl Share {
    pub(crate) fn units(&self) -> u32 {
        self.units
    }

    /// `units` of it, counted on their own, unless it has fewer.
    pub(crate) fn split(&mut self, units: u32) -> Option<Self> {
        self.units = self.units.checked_sub(units)?;
        Some(Self {
            units,
            taker: self.taker,
            is_whole: false,
            memory: Arc::clone(&self.memory),
        })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut state = self.memory.state();
        state.free += self.units;
        if self.taker == Taker::Page {
            state.of_pages -= self.units;
            state.pages -= usize::from(self.is_whole);
        }
        drop(state);
        self.memory.serve();
    }
}

/// Has whoever waits looked at again when one of them gives up.
struct GivesUp<'x>(&'x Arc<LargeMemory>);

impl Drop for GivesUp<'_> {
    fn drop(&mut self) {
        self.0.serve();
    }
}

impl LargeMemory {
    pub(crate) fn new(units: u32) -> Arc<Self> {
        Arc::new(Self {
            units,
            state: Mutex::new(State {
                free: units,
                of_pages: 0,
                pages: 0,
                messages_waiting: VecDeque::new(),
                pages_waiting: VecDeque::new(),
                messages_due: 0,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing panics while it is locked.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn free(&self) -> u32 {
        self.state().free
    }

    /// Waits for the turn of a message that needs `units`, or all there are.
    pub(crate) async fn message(self: &Arc<Self>, units: u32) -> Option<Share> {
        self.wait(Taker::Message, units).await
    }

    /// Waits for the turn of a page.
    pub(crate) async fn page(self: &Arc<Self>, units: u32) -> Option<Share> {
        self.wait(Taker::Page, units).await
    }

    /// `units` for a page, when they are free, nobody waits, and few pages are
    /// made.
    pub(crate) fn page_now(self: &Arc<Self>, units: u32) -> Option<Share> {
        let mut state = self.state();
        state.forget_who_left();
        let is_free = state.messages_waiting.is_empty()
            && state.pages_waiting.is_empty()
            && state.pages < CONTENT_PAGES_AT_ONCE
            && units <= state.free;
        is_free.then(|| self.share(&mut state, Taker::Page, units))
    }

    async fn wait(self: &Arc<Self>, taker: Taker, units: u32) -> Option<Share> {
        let units = units.min(self.units);
        let (turn, comes) = oneshot::channel();
        {
            let mut state = self.state();
            let waiting = match taker {
                Taker::Message => &mut state.messages_waiting,
                Taker::Page => &mut state.pages_waiting,
            };
            waiting.push_back(Waiting { units, turn });
        }
        let _gives_up = GivesUp(self);
        self.serve();
        comes.await.ok()
    }

    fn share(self: &Arc<Self>, state: &mut State, taker: Taker, units: u32) -> Share {
        state.free -= units;
        if taker == Taker::Page {
            state.of_pages += units;
            state.pages += 1;
        }
        Share {
            units,
            taker,
            is_whole: true,
            memory: Arc::clone(self),
        }
    }

    /// Gives their turn to those who have one now.
    fn serve(self: &Arc<Self>) {
        loop {
            let mut state = self.state();
            state.forget_who_left();
            let Some((taker, waiting)) = state.next(self.units) else {
                return;
            };
            let share = self.share(&mut state, taker, waiting.units);
            // Whoever left meanwhile gives it back at once, which locks again.
            drop(state);
            let _ = waiting.turn.send(share);
        }
    }
}

impl State {
    fn forget_who_left(&mut self) {
        let is_there = |waiting: &Waiting| !waiting.turn.is_closed();
        self.messages_waiting.retain(is_there);
        let pages = self.pages_waiting.len();
        self.pages_waiting.retain(is_there);
        if self.pages_waiting.len() < pages {
            self.messages_due = self.messages_waiting.len();
        }
        self.messages_due = self.messages_due.min(self.messages_waiting.len());
    }

    /// Who is next, of `units` in all, when there is room.
    fn next(&mut self, units: u32) -> Option<(Taker, Waiting)> {
        let of_messages = units - self.free - self.of_pages;
        let message = self.messages_waiting.front().map(|waiting| waiting.units);
        // Whether it waits for pages alone.
        let could_be_read = message.is_some_and(|needed| needed <= units - of_messages);
        let is_due = could_be_read && self.messages_due > 0;
        if let Some(page) = self.pages_waiting.front()
            && self.pages == 0
            && !is_due
        {
            if page.units > self.free {
                return None;
            }
            self.messages_due = self.messages_due.max(usize::from(message.is_some()));
            return Some((Taker::Page, self.pages_waiting.pop_front()?));
        }
        if message? > self.free {
            return None;
        }
        self.messages_due = self.messages_due.saturating_sub(1);
        Some((Taker::Message, self.messages_waiting.pop_front()?))
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    const ALL: u32 = 100;

    /// Someone who waits, or has their share.
    struct One<'x> {
        comes: Pin<Box<dyn Future<Output = Option<Share>> + 'x>>,
        has: Option<Share>,
    }

    impl<'x> One<'x> {
        fn new(comes: impl Future<Output = Option<Share>> + 'x) -> Self {
            let comes = Box::pin(comes);
            let mut one = Self { comes, has: None };
            one.has_it();
            one
        }

        fn has_it(&mut self) -> bool {
            let context = &mut Context::from_waker(Waker::noop());
            if self.has.is_none()
                && let Poll::Ready(share) = self.comes.as_mut().poll(context)
            {
                self.has = share;
            }
            self.has.is_some()
        }
    }

    #[test]
    fn messages_have_their_turns_in_their_order() {
        let memory = LargeMemory::new(ALL);
        let mut first = One::new(memory.message(60));
        let mut second = One::new(memory.message(60));
        let mut third = One::new(memory.message(10));
        assert!(first.has_it() && !second.has_it());
        assert!(!third.has_it(), "a small one would keep the second waiting");
        // What is given back early counts.
        let mut share = first.has.take().expect("its turn");
        let kept = share.split(20).expect("less than it has");
        assert!(share.split(41).is_none());
        assert_eq!(share.units(), 40);
        drop(share);
        assert!(second.has_it() && third.has_it());
        drop((second, third));
        assert_eq!(memory.free(), 80);
        drop(kept);
        // More than there is waits for all of it.
        assert!(One::new(memory.message(u32::MAX)).has_it());
        assert_eq!(memory.free(), ALL);
    }

    #[test]
    fn a_page_takes_what_is_free_while_nobody_waits() {
        let memory = LargeMemory::new(ALL);
        let mut made: Vec<_> = (0..CONTENT_PAGES_AT_ONCE)
            .map(|_| memory.page_now(1).expect("free"))
            .collect();
        assert!(memory.page_now(1).is_none(), "few are made at once");
        made.pop();
        assert!(memory.page_now(ALL).is_none());
        let message = One::new(memory.message(ALL));
        assert!(memory.page_now(1).is_none(), "a message waits");
        drop(message);
        let page = One::new(memory.page(ALL));
        assert!(memory.page_now(1).is_none(), "a page waits");
        drop(page);
        assert!(memory.page_now(1).is_some());
    }

    /// Neither keeps the other waiting for more than one of its own.
    #[test]
    fn pages_and_messages_take_turns() {
        let memory = LargeMemory::new(ALL);
        let mut under_way = One::new(memory.message(ALL));
        let mut messages: Vec<_> = (0..3).map(|_| One::new(memory.message(ALL))).collect();
        let mut pages: Vec<_> = (0..3).map(|_| One::new(memory.page(1))).collect();
        assert!(under_way.has_it() && !messages[0].has_it() && !pages[0].has_it());
        drop(under_way);
        for (page, message) in pages.iter_mut().zip(&mut messages) {
            assert!(page.has_it(), "it is its turn");
            assert!(!message.has_it());
            page.has = None;
            assert!(message.has_it(), "one page went before it");
            message.has = None;
        }
        assert_eq!(memory.free(), ALL);
    }

    /// A message that is judged holds what the next one needs: the pages use
    /// the rest meanwhile, one after the other.
    #[test]
    fn pages_go_on_while_no_message_could() {
        let memory = LargeMemory::new(ALL);
        let mut judged = One::new(memory.message(30));
        assert!(judged.has_it());
        let mut next = One::new(memory.message(ALL));
        let mut pages: Vec<_> = (0..5).map(|_| One::new(memory.page(20))).collect();
        for at in 0..pages.len() - 1 {
            assert!(pages[at].has_it() && !pages[at + 1].has_it(), "one: {at}");
            pages[at].has = None;
        }
        // It could now, but for the page that is made.
        drop(judged);
        let mut late = One::new(memory.page(1));
        assert!(!next.has_it());
        pages.clear();
        assert!(next.has_it() && !late.has_it());
        drop(next);
        assert!(late.has_it());
    }

    /// One that needs much waits for several messages to end, and those behind
    /// it do not take what they give back. They go first once it gives up.
    #[test]
    fn a_large_page_has_its_turn_or_gives_up() {
        let memory = LargeMemory::new(ALL);
        let mut held: Vec<_> = (0..4).map(|_| One::new(memory.message(25))).collect();
        let mut messages: Vec<_> = (0..4).map(|_| One::new(memory.message(25))).collect();
        let mut page = One::new(memory.page(50));
        held.pop();
        assert!(!page.has_it() && !messages[0].has_it());
        held.pop();
        assert!(page.has_it());
        drop(page);
        assert!(messages[1].has_it() && !messages[2].has_it());

        let page = One::new(memory.page(ALL));
        held.pop();
        assert!(
            !messages[2].has_it(),
            "it would take what the page waits for"
        );
        let mut more = One::new(memory.message(50));
        drop(page);
        assert!(messages[2].has_it());
        let mut next = One::new(memory.page(1));
        held.pop();
        assert!(messages[3].has_it());
        assert!(!more.has_it() && !next.has_it());
        // What one gives back is too little for the message, not for the page.
        messages.truncate(2);
        assert!(next.has_it() && !more.has_it());
        drop(next);
        assert!(more.has_it());
    }
}
