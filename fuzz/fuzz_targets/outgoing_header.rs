//! The header of a message an application submits (`mime`), any bytes: one that
//! is not refused is written with one `From`, which every reader takes for the
//! one that was checked, without blind recipients, and with fields that came or
//! that the server adds. A scan that shares no code with `mime` finds no other
//! address in it.

#![no_main]

#[path = "../../crates/mime/tests/support/outgoing.rs"]
#[expect(dead_code, reason = "the seeds hold the headers")]
mod outgoing;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    // A refusal is an answer too.
    let _ = outgoing::check(bytes);
});
