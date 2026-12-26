//! The sockets of a nameserver whose answers a test makes byte by byte, for the
//! tests of every crate.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;

/// Answers on port 53 of `address`, one of its own on the loopback, until the end of
/// the process: to each query over UDP, or TCP when the second is true, what `answer`
/// gives, or nothing.
pub fn serve(
    address: Ipv4Addr,
    answer: impl Fn(&[u8], bool) -> Option<Vec<u8>> + Send + Sync + 'static,
) {
    let answer = Arc::new(answer);
    let socket = UdpSocket::bind((address, 53)).expect("bound");
    let listener = TcpListener::bind((address, 53)).expect("bound");
    let over_udp = Arc::clone(&answer);
    std::thread::spawn(move || {
        let mut query = [0; 4_096];
        while let Ok((length, peer)) = socket.recv_from(&mut query) {
            if let Some(answer) = over_udp(&query[..length], false) {
                let _ = socket.send_to(&answer, peer);
            }
        }
    });
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let answer = Arc::clone(&answer);
            std::thread::spawn(move || serve_stream(stream, &*answer));
        }
    });
}

fn serve_stream(mut stream: TcpStream, answer: &impl Fn(&[u8], bool) -> Option<Vec<u8>>) {
    let mut length = [0; 2];
    while stream.read_exact(&mut length).is_ok() {
        let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        if let Some(answer) = answer(&query, true) {
            let length = u16::try_from(answer.len()).expect("an answer fits");
            let _ = stream.write_all(&[&length.to_be_bytes(), &answer[..]].concat());
        }
    }
}
