#![forbid(unsafe_code)]

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH};

pub fn read_the_system_clock() -> SystemTime {
    SystemTime::now()
}

pub fn read_the_monotonic_clock() -> Instant {
    Instant::now()
}

pub fn time_since_the_epoch() -> Result<Duration, SystemTimeError> {
    UNIX_EPOCH.elapsed()
}

pub fn time_since(start: Instant) -> Duration {
    start.elapsed()
}

pub fn resolve(host: &str) -> io::Result<Vec<SocketAddr>> {
    Ok((host, 25).to_socket_addrs()?.collect())
}
