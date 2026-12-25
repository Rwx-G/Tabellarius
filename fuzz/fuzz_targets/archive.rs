//! The directories of archives (`mime`, AD-15): any bytes, as a stranger sends
//! them.

#![no_main]

#[path = "../../crates/mime/tests/support/examined.rs"]
mod examined;
#[path = "../../crates/mime/tests/support/files.rs"]
mod files;
#[allow(dead_code, reason = "one function of it encodes the files")]
#[path = "../../crates/mime/tests/support/shapes.rs"]
mod shapes;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    examined::check_file(bytes, shapes::base64, &["zip"]);
    examined::check_file(bytes, shapes::base64, &[]);
});
