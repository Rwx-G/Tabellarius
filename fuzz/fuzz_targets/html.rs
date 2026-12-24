//! The HTML of messages (`mime`, FR-32): any text, as a stranger writes it.
//! What must hold of every clean page is what the tests of the crate check.

#![no_main]

#[path = "../../crates/mime/tests/support/markup.rs"]
mod markup;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    markup::check(&String::from_utf8_lossy(bytes));
});
