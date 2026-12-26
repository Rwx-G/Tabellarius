//! What work costs, whatever else the machine does meanwhile.

use std::time::Duration;

/// The time of a processor this thread had so far: the first number of
/// `/proc/thread-self/schedstat`, in nanoseconds.
pub fn processor_time() -> Duration {
    let line = std::fs::read_to_string("/proc/thread-self/schedstat").expect("Linux");
    let time = line.split(' ').next().expect("a number");
    Duration::from_nanos(time.parse().expect("a number"))
}
