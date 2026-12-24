//! Messages (`mime`, AD-15): any bytes, as a stranger sends them. What must
//! hold of every reading is what the tests of the crate check too. Here the
//! memory a reading takes, and its text for a search, is counted as well.

#![no_main]

#[path = "../../crates/mime/tests/support/properties.rs"]
mod properties;

use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};

use libfuzzer_sys::fuzz_target;
use tabellarius_types::limits::{SEARCH_BODY_MAX_BYTES, mime_read_memory_max_bytes};

/// The size a message is brought to when a piece of it is repeated: past
/// every limit on headers.
const REPEATED: usize = 3 << 19;

/// One message in so many is repeated: reading a long one costs the time of
/// thousands of short ones.
const ONE_IN: usize = 1_024;

/// The allocator of the system, with a count of what is held.
struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to `System` with the arguments it came with, so the
// contract of `GlobalAlloc` holds here as it does there.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let held = HELD.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(held, Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `pointer` comes from `alloc` above, with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The message, or for a few the message with the lines in its middle
/// repeated. The choice depends on the bytes alone, so a crash replays.
fn repeated(bytes: &[u8]) -> Cow<'_, [u8]> {
    let sum = bytes.iter().fold(0_usize, |sum, &byte| {
        sum.wrapping_mul(31).wrapping_add(usize::from(byte))
    });
    if sum % ONE_IN != 0 {
        return Cow::Borrowed(bytes);
    }
    let line_after = |at: usize| {
        let rest = &bytes[at..];
        at + rest
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(rest.len(), |end| end + 1)
    };
    let start = line_after(bytes.len() / 4);
    let end = line_after(start.max(bytes.len() / 2));
    // Bytes without lines are repeated from the middle on.
    let start = if start < end { start } else { bytes.len() / 2 };
    let piece = &bytes[start..end];
    if piece.is_empty() {
        return Cow::Borrowed(bytes);
    }
    let middle = piece.repeat(REPEATED / piece.len());
    Cow::Owned([&bytes[..start], &middle, &bytes[end..]].concat())
}

fuzz_target!(|bytes: &[u8]| {
    let bytes = repeated(bytes);
    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let message = tabellarius_mime::read(&bytes);
    let peak = PEAK.load(Ordering::Relaxed) - before;
    assert!(
        peak <= mime_read_memory_max_bytes(bytes.len()),
        "{peak} bytes to read {}",
        bytes.len()
    );
    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let text = tabellarius_mime::searchable_text(&message, &bytes, SEARCH_BODY_MAX_BYTES);
    let peak = PEAK.load(Ordering::Relaxed) - before;
    drop((message, text));
    assert!(
        peak <= mime_read_memory_max_bytes(bytes.len()),
        "{peak} bytes for the text of {}",
        bytes.len()
    );
    properties::check(&bytes);
});
