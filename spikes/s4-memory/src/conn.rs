//! A line-oriented connection, plaintext or TLS, with the buffers a real
//! session holds for its whole life: a read buffer and a write buffer of
//! fixed capacity (tokio's `BufStream`). Shared by the server sessions and
//! the load client; the STARTTLS upgrade drops the plaintext buffers,
//! including any bytes the peer sent before the handshake (AD-15).
//!
//! A line is read at most `MAX_LINE` bytes at a time and is cancel safe:
//! the bytes of a line read before a cancelled read (a `select!` branch
//! that lost) stay in the connection's partial line.

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;

/// Read buffer of every session, bytes (tokio's default).
pub const READ_BUFFER: usize = 8 * 1024;
/// Write buffer of every session, bytes (tokio's default).
pub const WRITE_BUFFER: usize = 8 * 1024;
/// Longest line a session accepts.
const MAX_LINE: usize = 8 * 1024;

/// Each live variant carries the bytes of the line being read.
pub enum Conn<T> {
    Plain(BufStream<TcpStream>, Vec<u8>),
    Tls(BufStream<T>, Vec<u8>),
    /// In the middle of a STARTTLS upgrade.
    Upgrading,
}

fn upgrading() -> io::Error {
    io::Error::other("connection in the middle of a STARTTLS upgrade")
}

pub fn plain<T>(tcp: TcpStream) -> Conn<T> {
    Conn::Plain(
        BufStream::with_capacity(READ_BUFFER, WRITE_BUFFER, tcp),
        Vec::new(),
    )
}

pub fn tls<T: AsyncRead + AsyncWrite>(stream: T) -> Conn<T> {
    Conn::Tls(
        BufStream::with_capacity(READ_BUFFER, WRITE_BUFFER, stream),
        Vec::new(),
    )
}

/// Moves buffered bytes into `partial` up to the end of the line; `false` at
/// end of stream. Cancel safe: the only await is `fill_buf`, and bytes are
/// consumed only once they are in `partial`.
async fn take_line<S: AsyncBufRead + Unpin>(
    stream: &mut S,
    partial: &mut Vec<u8>,
) -> io::Result<bool> {
    loop {
        let available = stream.fill_buf().await?;
        if available.is_empty() {
            return Ok(false);
        }
        let end = available.iter().position(|&byte| byte == b'\n');
        let used = end.map_or(available.len(), |newline| newline + 1);
        if partial.len() + used > MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        partial.extend_from_slice(&available[..used]);
        stream.consume(used);
        if end.is_some() {
            return Ok(true);
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Conn<T> {
    /// The next line without its line end; `None` at end of stream.
    pub async fn read_line(&mut self, line: &mut String) -> io::Result<Option<()>> {
        line.clear();
        let (complete, partial) = match self {
            Conn::Plain(stream, partial) => (take_line(stream, partial).await?, partial),
            Conn::Tls(stream, partial) => (take_line(stream, partial).await?, partial),
            Conn::Upgrading => return Err(upgrading()),
        };
        if !complete {
            return Ok(None);
        }
        let text = String::from_utf8(std::mem::take(partial))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "line is not UTF-8"))?;
        line.push_str(text.trim_end_matches(['\r', '\n']));
        Ok(Some(()))
    }

    pub async fn send(&mut self, text: &str) -> io::Result<()> {
        match self {
            Conn::Plain(stream, _) => {
                stream.write_all(text.as_bytes()).await?;
                stream.flush().await
            }
            Conn::Tls(stream, _) => {
                stream.write_all(text.as_bytes()).await?;
                stream.flush().await
            }
            Conn::Upgrading => Err(upgrading()),
        }
    }

    /// The TCP stream of a plaintext connection, for STARTTLS.
    pub fn into_tcp(self) -> Option<TcpStream> {
        match self {
            Conn::Plain(stream, _) => Some(stream.into_inner()),
            Conn::Tls(..) | Conn::Upgrading => None,
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Conn::Tls(..))
    }

    pub fn tls_stream(&self) -> Option<&T> {
        match self {
            Conn::Plain(..) | Conn::Upgrading => None,
            Conn::Tls(stream, _) => Some(stream.get_ref()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn a_line_survives_a_cancelled_read() {
        let (mut peer, ours) = tokio::io::duplex(64);
        let mut conn = tls(ours);
        let mut line = String::new();
        peer.write_all(b"a3 DO").await.expect("write");
        let cancelled =
            tokio::time::timeout(Duration::from_millis(50), conn.read_line(&mut line)).await;
        assert!(cancelled.is_err(), "the read had no full line to return");
        peer.write_all(b"NE\r\n").await.expect("write");
        assert_eq!(conn.read_line(&mut line).await.expect("read"), Some(()));
        assert_eq!(line, "a3 DONE");
    }

    #[tokio::test]
    async fn a_line_stops_at_max_line() {
        let (mut peer, ours) = tokio::io::duplex(MAX_LINE * 2);
        let mut conn = tls(ours);
        let mut line = String::new();
        peer.write_all(&vec![b'x'; MAX_LINE + 1])
            .await
            .expect("write");
        let error = conn.read_line(&mut line).await.expect_err("too long");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
