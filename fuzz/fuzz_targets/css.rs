//! The style sheets and the style attributes of messages (`mime`, FR-32): any
//! text, in a page whose elements its rules may be for.

#![no_main]

#[path = "../../crates/mime/tests/support/markup.rs"]
mod markup;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let style = String::from_utf8_lossy(bytes);
    // The same text as a value: nothing in it ends the attribute.
    let value = style.replace('&', "&amp;").replace('"', "&quot;");
    markup::check(&format!(
        "<style>{style}</style><div class=a id=b><p>x</p><p class=\"a c\" style=\"{value}\">y \
         <a href=\"https://h.example/\">z</a></p></div>"
    ));
});
