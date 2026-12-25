//! What a file is by its name and by its bytes (`mime`, AD-15): any of both,
//! as a stranger sends them.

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
    let end = bytes.iter().position(|&byte| byte == b'\n');
    let (name, bytes) = bytes.split_at(end.unwrap_or(bytes.len()));
    let name = String::from_utf8_lossy(name);
    examined::check_name(&name);
    let end = tabellarius_mime::extension(&name).unwrap_or_default();
    let bytes = bytes.get(1..).unwrap_or_default();
    examined::check_file(bytes, shapes::base64, &[&end]);
});
