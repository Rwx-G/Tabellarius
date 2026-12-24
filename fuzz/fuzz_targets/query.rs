//! Searches (`query`): any conditions put together in any way. Those that are
//! built are within the limits and find, among a few messages, the ones the
//! search finds as it is written, by a second implementation that makes
//! nothing simpler. Those that are refused pass the limit that is named.

#![no_main]

#[expect(dead_code, reason = "the seeds use the rest")]
#[path = "../../crates/query/tests/support/model.rs"]
mod model;

use libfuzzer_sys::fuzz_target;
use tabellarius_query::fold;

fuzz_target!(|bytes: &[u8]| {
    let _ = model::check(bytes);
    let text = String::from_utf8_lossy(bytes);
    let folded = fold(&text);
    assert!(folded.len() <= text.len());
    assert_eq!(fold(&folded), folded);
});
