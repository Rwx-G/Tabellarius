//! The memory something takes at its highest, as the system counts it. A
//! counting allocator would need `unsafe`, which every crate but `vfs`
//! forbids (AD-15).

#[path = "../../../types/tests/support/memory.rs"]
#[expect(dead_code, reason = "what is private is not measured here")]
mod process;

use std::fs;

/// The value of a line of `/proc/self/status`, in bytes.
pub fn status(field: &str) -> usize {
    let size = process::size("self", field).expect("Linux");
    usize::try_from(size).expect("a size")
}

/// What `work` gives, and the most memory the process held during it above
/// what it held before.
///
/// Memory an allocator kept from earlier work hides as much of it: see
/// [`GIVE_BACK`].
pub fn peak_of<T>(work: impl FnOnce() -> T) -> (T, usize) {
    // The peak starts again from what is held now (proc_pid_clear_refs(5)).
    fs::write("/proc/self/clear_refs", "5").expect("the peak is reset");
    let before = status("VmRSS:");
    let done = work();
    (done, status("VmHWM:").saturating_sub(before))
}

/// The environment of a process whose allocator gives back what is freed, so
/// that several peaks may be measured in it (mallopt(3)).
pub const GIVE_BACK: [(&str, &str); 3] = [
    ("MALLOC_MMAP_THRESHOLD_", "65536"),
    ("MALLOC_TRIM_THRESHOLD_", "65536"),
    ("MALLOC_TOP_PAD_", "0"),
];
