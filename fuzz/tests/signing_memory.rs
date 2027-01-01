//! What signing a message takes of the memory, each allocation counted: the peak of
//! it may last for less time than the system looks at. Alone in its process, since
//! the count is that of all threads.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use tabellarius_fuzz::signed::{signatures, signers};
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::limits::{
    DKIM_OPEN_KEY_BYTES, OUTBOUND_PIECE_BYTES, OUTBOUND_SIGNING_BYTES, SIGNED_FIELDS_BYTES_MAX,
};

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

/// How many signatures the message with `header` has, and the most that was held
/// from its first byte to the last of them.
fn signed(header: &str) -> (usize, usize) {
    let message = format!("From: a@example.org\r\n{header}\r\nhello\r\n");
    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let signatures = signatures(message.as_bytes(), OUTBOUND_PIECE_BYTES);
    (
        signatures.len(),
        PEAK.load(Ordering::Relaxed).saturating_sub(before),
    )
}

/// The keys are measured where they are kept (`crates/crypto`).
#[test]
fn a_header_of_any_shape_is_signed_within_its_memory() {
    let of_keys = DkimKeyType::ALL.len() as u64 * DKIM_OPEN_KEY_BYTES;
    let bound = usize::try_from(OUTBOUND_SIGNING_BYTES - of_keys).expect("small");
    let most = SIGNED_FIELDS_BYTES_MAX - 1_024;
    let long = format!("References: {}\r\n", "a".repeat(most));
    let of = |field: &str, bytes: usize| field.repeat(bytes / field.len());
    for (header, count) in [
        (long, signers().len()),
        (of("Sender: a\r\n", 8 * 1_024), signers().len()),
        (of("Sender:\r\n", most / 2), 0),
        (of("Sender:\r\n", most), 0),
        (of("To:\r\n", most), 0),
    ] {
        let (found, held) = signed(&header);
        let shape = &header[..12.min(header.len())];
        println!(
            "{} bytes of {shape:?} take {held} bytes at most",
            header.len()
        );
        assert_eq!(found, count, "{shape:?}");
        assert!(held > header.len() / 2, "{shape:?}: {held}");
        assert!(held <= bound, "{shape:?}: {held}");
    }
}
