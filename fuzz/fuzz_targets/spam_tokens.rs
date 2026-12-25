//! What the statistics of the spam filter keep of a message (`spam`, FR-30): its
//! tokens, out of any bytes. What must hold is what the tests of the crate check.

#![no_main]

#[path = "../../crates/spam/tests/support/tokens.rs"]
mod tokens;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    tokens::check(bytes);
});
