//! A TCP relay that behaves like the middleboxes behind real hybrid
//! failures: it drops a connection whose first TLS record is longer than a
//! threshold. An X25519MLKEM768 ClientHello carries a 1,216-byte key share,
//! a classical one is a few hundred bytes, so a 1,000-byte threshold fails
//! the first outbound attempt and lets the classical retry through.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;

use crate::record::Record;

/// TLS record content type of a handshake message (RFC 8446 section 5.1).
const HANDSHAKE: u8 = 0x16;

pub fn run(listen: &str, upstream: &str, max_first_record: usize) -> io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    for client in listener.incoming() {
        let Ok(client) = client else { continue };
        let upstream = upstream.to_owned();
        thread::spawn(move || {
            if let Err(error) = relay(client, &upstream, max_first_record) {
                eprintln!("middlebox: {error}");
            }
        });
    }
    Ok(())
}

fn relay(client: TcpStream, upstream: &str, max_first_record: usize) -> io::Result<()> {
    let server = TcpStream::connect(upstream)?;
    let (mut from_server, mut to_client) = (server.try_clone()?, client.try_clone()?);
    let back = thread::spawn(move || {
        let _ = io::copy(&mut from_server, &mut to_client);
        let _ = to_client.shutdown(Shutdown::Both);
    });

    let (mut from_client, mut to_server) = (client.try_clone()?, server.try_clone()?);
    let mut buffer = [0u8; 16 * 1024];
    let mut inspected = false;
    loop {
        let read = from_client.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        // SMTP lines never start with 0x16, and the client writes its
        // ClientHello in one piece after the 220 that answers STARTTLS.
        if !inspected && buffer[0] == HANDSHAKE && read >= 5 {
            inspected = true;
            let length = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
            let dropped = length > max_first_record;
            Record::default()
                .str("direction", "middlebox")
                .str("upstream", upstream)
                .num("first_record_len", length as u64)
                .str("action", if dropped { "drop" } else { "pass" })
                .emit();
            if dropped {
                break;
            }
        }
        to_server.write_all(&buffer[..read])?;
    }
    let _ = server.shutdown(Shutdown::Both);
    let _ = client.shutdown(Shutdown::Both);
    let _ = back.join();
    Ok(())
}
