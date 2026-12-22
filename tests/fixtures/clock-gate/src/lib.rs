#![forbid(unsafe_code)]

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH};

use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::rt::{Read, Write};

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

pub fn read_the_runtime_clock() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

pub fn resolve_later(host: &str) -> impl Future<Output = io::Result<()>> {
    async move { tokio::net::lookup_host((host, 25)).await.map(drop) }
}

pub fn call_a_server(stream: impl Read + Write + Unpin) -> impl Future<Output = hyper::Result<()>> {
    async move { http1::handshake::<_, Incoming>(stream).await.map(drop) }
}

pub fn prepare_to_call_a_server() -> http1::Builder {
    http1::Builder::new()
}
