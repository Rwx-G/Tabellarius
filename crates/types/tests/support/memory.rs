//! The memory of a process as the system counts it (`proc_pid_status(5)`), for the
//! tests of every crate.

/// The line `field` of what the system says of `process`, a number or `self`, in
/// bytes; none when there is no such process.
pub fn size(process: &str, field: &str) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{process}/status")).ok()?;
    let line = status.lines().find_map(|line| line.strip_prefix(field))?;
    let kib = line.trim().strip_suffix(" kB")?;
    Some(1_024 * kib.trim().parse::<u64>().ok()?)
}

/// The private memory of this process, in bytes.
pub fn private_memory() -> u64 {
    size("self", "RssAnon:").expect("Linux")
}
