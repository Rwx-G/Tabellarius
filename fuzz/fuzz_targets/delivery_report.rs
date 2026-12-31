//! A delivery report as anyone may send it (`mime`), any bytes: what is read
//! is within its limits, each text of it on one line.

#![no_main]

#[path = "../../crates/mime/tests/support/reports.rs"]
mod reports;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| reports::check(bytes));
