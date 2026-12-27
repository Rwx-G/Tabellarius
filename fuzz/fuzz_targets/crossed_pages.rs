//! What a page costs the spam filter in which features meet (`spam`, FR-30): the bytes say
//! which, and how often each is written. All the work is held to the size of the page,
//! beside the longest stretch without a look at the budget.

#![no_main]

use std::time::Duration;

#[path = "../../crates/spam/tests/support/crossed.rs"]
mod crossed;

use crossed::{Crossed, cost_of};
use libfuzzer_sys::fuzz_target;

/// The size of the page.
const SIZE: usize = 32 << 10;

/// What it may take in a build that is as slow as this one.
const MOST: Duration = Duration::from_secs(4);
const STRETCH: Duration = Duration::from_millis(400);

fuzz_target!(|bytes: &[u8]| {
    let crossed = Crossed::of(bytes);
    let mail = crossed.mail(SIZE);
    // What else the machine does only adds to it.
    let is_right = (0..5).any(|_| {
        let cost = cost_of(&mail);
        cost.all <= MOST && cost.stretch <= STRETCH
    });
    assert!(is_right, "{:?}: {crossed}", cost_of(&mail));
});
