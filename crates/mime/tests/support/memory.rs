//! The memory something takes at its highest, as the system counts it. A
//! counting allocator would need `unsafe`, which every crate but `vfs`
//! forbids (AD-15).

use std::fs;

/// The value of a line of `/proc/self/status`, in bytes.
pub fn status(field: &str) -> usize {
    let status = fs::read_to_string("/proc/self/status").expect("Linux");
    let line = status.lines().find_map(|line| line.strip_prefix(field));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
    1_024
        * kib
            .expect("a size")
            .trim()
            .parse::<usize>()
            .expect("a number")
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
#[allow(dead_code, reason = "one of the two users measures once a process")]
pub const GIVE_BACK: [(&str, &str); 3] = [
    ("MALLOC_MMAP_THRESHOLD_", "65536"),
    ("MALLOC_TRIM_THRESHOLD_", "65536"),
    ("MALLOC_TOP_PAD_", "0"),
];
