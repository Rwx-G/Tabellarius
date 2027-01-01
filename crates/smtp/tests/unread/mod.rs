//! The side of a peer that leaves as much unread in a TLS session as it can,
//! for the tests that measure the memory of a session.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tabellarius_tls::ClientStream;
use tabellarius_tls::verifier::KEY_UPDATE;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::task::JoinSet;

/// The longest plaintext of a TLS record (RFC 8446, section 5.1).
pub const TLS_RECORD_BYTES: usize = 1 << 14;
/// Its type, its version and its length.
const TLS_RECORD_HEADER_BYTES: usize = 5;
/// The bytes `rustls` holds at most for a handshake message whose end did not
/// come (its `DeframerVecBuffer`), headers of records included. With so many
/// it refuses to read on.
const RUSTLS_HANDSHAKE_BYTES: usize = 0xffff;

/// One end of a connection, which says how many bytes it took and whether it
/// waits for more.
pub struct End {
    stream: DuplexStream,
    /// The bytes written.
    sent: Arc<AtomicUsize>,
    /// The bytes read when there was nothing more to read last.
    pub had_at_rest: Arc<AtomicUsize>,
    read: usize,
}

impl End {
    pub fn new(stream: DuplexStream) -> Self {
        Self {
            stream,
            sent: Arc::default(),
            had_at_rest: Arc::default(),
            read: 0,
        }
    }
}

impl AsyncRead for End {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.stream).poll_read(context, buffer);
        self.read += buffer.filled().len() - before;
        if polled.is_pending() {
            self.had_at_rest.store(self.read, Ordering::Relaxed);
        }
        polled
    }
}

impl AsyncWrite for End {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.stream).poll_write(context, bytes);
        if let Poll::Ready(Ok(written)) = polled {
            self.sent.fetch_add(written, Ordering::Relaxed);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// What the TLS session holds that is not read yet.
#[derive(Clone, Copy, Debug)]
pub enum Unread {
    /// The longest record, cut before its end.
    Record,
    /// A handshake message in several records, as long as `rustls` takes one
    /// after the handshake, cut before its end.
    HandshakeMessage,
}

/// Says `sent` over `peer`, hears `last`, then leaves `unread`. Returns once one
/// of `sessions`, whose end counts `had_at_rest`, read all there is. Gives the
/// connection, without what the client of the test held of it.
pub async fn leave_unread(
    peer: ClientStream<End>,
    sent: &[u8],
    last: &str,
    unread: Unread,
    had_at_rest: &AtomicUsize,
    sessions: &mut JoinSet<()>,
) -> End {
    let (mut heard, mut said) = tokio::io::split(peer);
    let talk = async {
        said.write_all(sent).await.expect("sent");
        said.flush().await.expect("sent");
    };
    tokio::join!(talk, read_until(&mut heard, last));
    let mut peer = heard.unsplit(said);
    let before = peer.get_ref().0.sent.load(Ordering::Relaxed);
    let most = match unread {
        Unread::Record => TLS_RECORD_HEADER_BYTES + TLS_RECORD_BYTES + 256,
        Unread::HandshakeMessage => {
            // Its type and its length: more than what comes.
            let mut message = vec![KEY_UPDATE, 0, 0xff, 0xff];
            message.resize(3 * TLS_RECORD_BYTES, 0);
            peer.write_all(&message).await.expect("sent");
            peer.flush().await.expect("sent");
            RUSTLS_HANDSHAKE_BYTES
        }
    };
    let (mut peer, _) = peer.into_inner();
    let sent = peer.sent.load(Ordering::Relaxed) - before;
    // The header of a record, of data for all the server knows, and what
    // leaves it one byte short of the end.
    let rest = most - sent - TLS_RECORD_HEADER_BYTES;
    let [high, low] = u16::try_from(rest).expect("a length").to_be_bytes();
    peer.write_all(&[23, 3, 3, high, low]).await.expect("sent");
    peer.write_all(&vec![0; rest - 1]).await.expect("sent");
    while had_at_rest.load(Ordering::Relaxed) < peer.sent.load(Ordering::Relaxed) {
        assert_eq!(sessions.try_join_next().map(|ended| ended.is_ok()), None);
        tokio::task::yield_now().await;
    }
    peer
}

pub async fn read_until(peer: &mut (impl AsyncRead + Unpin), last: &str) {
    let mut heard = String::new();
    let mut part = [0; 1 << 10];
    while !heard.contains(last) {
        let read = peer.read(&mut part).await.expect("read");
        assert!(read > 0, "closed: {heard}");
        heard += std::str::from_utf8(&part[..read]).expect("replies are text");
    }
}
