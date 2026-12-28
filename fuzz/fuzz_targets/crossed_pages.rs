//! What a page costs the spam filter in which features meet (`spam`, FR-30), and what it
//! costs to show it: the bytes say which, and how often each is written. All the work is
//! held to the size of the page, beside the longest stretch without a look at the budget.

#![no_main]

use std::time::Duration;

#[path = "../../crates/spam/tests/support/crossed.rs"]
mod crossed;

use crossed::{Cost, Crossed, cost_of, cost_to_show};
use libfuzzer_sys::fuzz_target;

/// The size of the page.
const SIZE: usize = 32 << 10;

/// What it may take in this build, which takes some 16 times as long as a release for
/// the longest stretch. That one has the bound of `crossed_cost.rs` so many times over: with
/// half of it, a hosted runner that runs two targets at once measured pages again until
/// the time of the input was over.
const MOST: Duration = Duration::from_secs(4);
const STRETCH: Duration = Duration::from_millis(16 * 50);

fuzz_target!(|bytes: &[u8]| {
    let crossed = Crossed::of(bytes);
    let mail = crossed.mail(SIZE);
    // What else the machine does only adds to it.
    let is_right = |cost: &dyn Fn() -> Cost| {
        (0..5).any(|_| {
            let cost = cost();
            cost.all <= MOST && cost.stretch <= STRETCH
        })
    };
    let reads = || cost_of(&mail);
    assert!(is_right(&reads), "{:?}: {crossed}", reads());
    let page = crossed.page(SIZE);
    let shows = || cost_to_show(&page);
    assert!(is_right(&shows), "to show it, {:?}: {crossed}", shows());
});
