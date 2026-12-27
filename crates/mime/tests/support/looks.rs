//! How long work goes on without a look at its budget: a thread cannot be stopped
//! from outside, so whoever waits for it waits as long as that.

#![allow(dead_code, reason = "each of those that include it uses a part of it")]

use std::cell::Cell;
use std::time::{Duration, Instant};

/// A budget that knows how long it was not looked at. It never ends for who asks
/// [`Looks::go_on`].
pub struct Looks {
    start: Instant,
    last: Cell<Instant>,
    longest: Cell<Duration>,
}

#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
impl Looks {
    pub fn new() -> Self {
        let start = Instant::now();
        Self {
            start,
            last: Cell::new(start),
            longest: Cell::new(Duration::ZERO),
        }
    }

    /// What the work asks.
    pub fn go_on(&self) -> bool {
        let last = self.last.replace(Instant::now());
        let stretch = self.last.get() - last;
        self.longest.set(self.longest.get().max(stretch));
        true
    }

    /// What work asks that may take `most`, counted from the start of the budget.
    pub fn go_on_for(&self, most: Duration) -> bool {
        self.go_on();
        self.last.get() - self.start < most
    }

    /// The longest stretch of `work`, which asks the budget it is given, run again
    /// while that is more than `most`: what else the machine does only adds to it.
    pub fn stretch_of<T>(most: Duration, mut work: impl FnMut(&Self) -> T) -> (T, Duration) {
        let mut least = Duration::MAX;
        let mut left = 10;
        loop {
            let looks = Self::new();
            let done = work(&looks);
            least = least.min(looks.longest());
            left -= 1;
            if least <= most || left == 0 {
                return (done, least);
            }
        }
    }

    /// The longest time between two looks, from the start until now.
    pub fn longest(&self) -> Duration {
        self.go_on();
        self.longest.get()
    }
}
