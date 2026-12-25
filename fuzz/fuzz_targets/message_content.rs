//! What the spam filter reads of the texts of a message (`spam`, FR-30): the text
//! its reader sees, what is hidden, the links and the pictures, out of any bytes.
//! What must hold is what the tests of the crate check.

#![no_main]

#[path = "../../crates/spam/tests/support/content.rs"]
mod content;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    content::check(bytes);
});
