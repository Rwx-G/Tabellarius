//! Where a link of a message leads past the redirectors it names (`spam`,
//! FR-30), out of any text. Nothing is fetched. What must hold is what the tests
//! of the crate check.

#![no_main]

#[path = "../../crates/spam/tests/support/links.rs"]
mod links;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    links::check(text);
});
