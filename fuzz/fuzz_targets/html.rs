//! The HTML of messages (`mime`, FR-32): any text, as a stranger writes it.
//! What must hold of every clean page is what the tests of the crate check.

#![no_main]

#[path = "../../crates/mime/tests/support/markup.rs"]
mod markup;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    markup::check(&String::from_utf8_lossy(bytes));
    // What is left out before the page is decoded, in charsets that read bytes otherwise.
    for charset in ["shift_jis", "gb18030", "windows-1252"] {
        markup::check_start(bytes, charset);
    }
});
