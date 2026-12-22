//! Whether the kernel holds the system clock synchronized, read with
//! adjtimex(2). It is here because no safe API of the workspace reads it and
//! this is the one crate with `unsafe` code.

use std::ffi::{c_int, c_long, c_uint};
use std::io;

/// The error bound past which the kernel calls the clock unsynchronized, in
/// microseconds: `NTP_PHASE_LIMIT` of the kernel, 16 seconds. The bound
/// grows from the last correction on, and starts there at boot.
const ERROR_BOUND_LIMIT: c_long = 16_000_000;

/// `struct timex` of the kernel for 64-bit systems.
#[repr(C)]
#[derive(Default)]
struct Timex {
    modes: c_uint,
    offset: c_long,
    freq: c_long,
    maxerror: c_long,
    esterror: c_long,
    status: c_int,
    constant: c_long,
    precision: c_long,
    tolerance: c_long,
    time: [c_long; 2],
    tick: c_long,
    ppsfreq: c_long,
    jitter: c_long,
    shift: c_int,
    stabil: c_long,
    jitcnt: c_long,
    calcnt: c_long,
    errcnt: c_long,
    stbcnt: c_long,
    tai: c_int,
    reserved: [c_int; 11],
}

// The size the kernel writes, on every 64-bit architecture.
const _: () = assert!(size_of::<Timex>() == 208);

/// Whether something keeps the system clock synchronized, as the kernel
/// tells: its error bound is below the limit. The flag `STA_UNSYNC` is left
/// aside, as `timedatectl` does: a time daemon may set it only to keep the
/// kernel away from the hardware clock.
#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
pub fn system_clock_is_synchronized() -> io::Result<bool> {
    unsafe extern "C" {
        fn adjtimex(state: *mut Timex) -> c_int;
    }
    // All zeros, `modes` included: a read that changes nothing.
    let mut state = Timex::default();
    // SAFETY: `state` is a live, exclusively borrowed `struct timex` of the
    // size the kernel writes, and the call keeps no pointer to it.
    if unsafe { adjtimex(&raw mut state) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(state.maxerror < ERROR_BOUND_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the host answers is its own: only that it does is known here.
    #[test]
    #[cfg_attr(miri, ignore = "Miri has no adjtimex")]
    fn the_kernel_tells_the_state_of_the_clock() {
        system_clock_is_synchronized().expect("readable by every user");
    }
}
