//! The bytes of a message: those the caller hands over, then those stored.

use std::io::{self, Read};
use std::sync::Arc;

use crate::steps::Origin;
use crate::trace::{ReturnPath, TraceHeader};
use crate::turns::Memory;

/// The empty line that ends the headers.
const EMPTY_LINE: &[u8] = b"\r\n";

/// A message to deliver: where it comes from, where its bytes are read from,
/// and the trace headers put before them. There is a constructor for each
/// [`Origin`], which gives it the trace headers it has: mail always has its
/// `Return-Path`, and what was mail elsewhere is stored as it was there.
///
/// The bytes are read once the delivery has its turn, so a caller that keeps
/// them on disk holds none of them in memory while it waits. The reader
/// gives bytes the caller has already, in memory or on disk: one that waited
/// for a peer would hold a place and its memory for as long as the peer
/// likes.
pub struct IncomingMessage {
    pub(crate) origin: Origin,
    trace: String,
    pub(crate) received_at_unix_ms: i64,
    size: usize,
    received: Box<dyn Read + Send>,
}

impl IncomingMessage {
    /// Mail somebody sent: the `size` bytes that `received` gives, stored as
    /// they are below `return_path`, then `trace`, in order. A `Return-Path`
    /// among the bytes is only one more header the sender wrote. The server
    /// received them at `received_at_unix_ms` (UTC Unix milliseconds).
    ///
    /// When the bytes begin with a space or a tab, an empty line goes
    /// between the two: they would continue the last trace header otherwise,
    /// and say something in the name of the server.
    pub fn mail(
        return_path: &ReturnPath,
        trace: &[TraceHeader],
        received_at_unix_ms: i64,
        size: usize,
        received: impl Read + Send + 'static,
    ) -> Self {
        let headers = [return_path.as_text()];
        let headers = headers
            .into_iter()
            .chain(trace.iter().map(TraceHeader::as_text));
        Self {
            origin: Origin::Mail,
            trace: headers.collect(),
            received_at_unix_ms,
            size,
            received: Box::new(received),
        }
    }

    /// A message the server wrote itself at `written_at_unix_ms`, about
    /// which nobody wants a report: its `Return-Path` is the null one.
    pub fn notification(
        written_at_unix_ms: i64,
        size: usize,
        written: impl Read + Send + 'static,
    ) -> Self {
        Self {
            origin: Origin::Notification,
            ..Self::mail(&ReturnPath::null(), &[], written_at_unix_ms, size, written)
        }
    }

    /// A message from another server, which received it at
    /// `received_at_unix_ms`: stored as it was there, with the trace headers
    /// it has and no other, so that its size and its bytes are those the
    /// clients of the User know.
    pub fn import(
        received_at_unix_ms: i64,
        size: usize,
        source: impl Read + Send + 'static,
    ) -> Self {
        Self {
            origin: Origin::Import,
            trace: String::new(),
            received_at_unix_ms,
            size,
            received: Box::new(source),
        }
    }

    /// How many bytes are stored at most: an empty line may go below the
    /// trace headers.
    pub(crate) fn stored_size(&self) -> usize {
        let trace = match self.trace.len() {
            0 => 0,
            trace => trace + EMPTY_LINE.len(),
        };
        trace.saturating_add(self.size)
    }

    /// The bytes to store. Fails when there are not as many as announced:
    /// the memory was counted for that number.
    pub(crate) fn read(self) -> io::Result<Vec<u8>> {
        let mut stored = Vec::new();
        stored.try_reserve_exact(self.stored_size())?;
        stored.extend_from_slice(self.trace.as_bytes());
        let size = u64::try_from(self.size).unwrap_or(u64::MAX);
        let mut received = self.received;
        let mut announced = received.by_ref().take(size);
        let mut first = Vec::new();
        announced.by_ref().take(1).read_to_end(&mut first)?;
        if !self.trace.is_empty() && matches!(first[..], [b' ' | b'\t']) {
            stored.extend_from_slice(EMPTY_LINE);
        }
        stored.append(&mut first);
        announced.read_to_end(&mut stored)?;
        if announced.limit() > 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if received.take(1).read_to_end(&mut Vec::new())? > 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(stored)
    }
}

/// The bytes a delivery stores, with the memory counted for them, which is
/// given back when the last holder lets them go.
#[derive(Clone)]
pub(crate) struct StoredBytes(Arc<(Vec<u8>, Memory)>);

impl StoredBytes {
    pub(crate) fn new(bytes: Vec<u8>, memory: Memory) -> Self {
        Self(Arc::new((bytes, memory)))
    }
}

impl AsRef<[u8]> for StoredBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(size: usize, received: &'static [u8]) -> IncomingMessage {
        IncomingMessage::mail(&ReturnPath::null(), &[], 0, size, received)
    }

    /// The bytes stored of `message`, which the memory was counted for.
    fn stored(message: IncomingMessage) -> String {
        let size = message.stored_size();
        let stored = message.read().expect("read");
        assert!(stored.len() <= size);
        assert_eq!(stored.capacity(), size, "no more memory than was counted");
        String::from_utf8(stored).expect("text")
    }

    #[test]
    fn the_trace_headers_come_first_and_in_order() {
        let trace = [
            TraceHeader::new("Received", &["by b"]).expect("a line"),
            TraceHeader::new("X-Second", &["c"]).expect("a line"),
        ];
        let received = b"Return-Path: <user02@example.org>\r\n\r\nHello";
        let size = received.len();
        let message = IncomingMessage::mail(&ReturnPath::null(), &trace, 0, size, &received[..]);
        assert_eq!(
            stored(message),
            "Return-Path: <>\r\nReceived: by b\r\nX-Second: c\r\n\
             Return-Path: <user02@example.org>\r\n\r\nHello"
        );
    }

    /// Gives one byte at each read.
    struct OneByOne(&'static [u8]);

    impl Read for OneByOne {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let one = buffer.len().min(1);
            self.0.read(&mut buffer[..one])
        }
    }

    #[test]
    fn a_message_that_begins_with_a_blank_continues_no_trace_header() {
        for received in [&b" forged; by us\r\nSubject: a\r\n\r\nb"[..], b"\tx", b" "] {
            let text = std::str::from_utf8(received).expect("text");
            let below = format!("Return-Path: <>\r\n\r\n{text}");
            let size = received.len();
            assert_eq!(stored(message(size, received)), below);
            let slow = IncomingMessage::mail(&ReturnPath::null(), &[], 0, size, OneByOne(received));
            assert_eq!(stored(slow), below);
            let notification = IncomingMessage::notification(0, size, received);
            assert_eq!(stored(notification), below);
        }
        assert_eq!(stored(message(2, b"\r\n")), "Return-Path: <>\r\n\r\n");
    }

    #[test]
    fn an_import_is_stored_as_it_was() {
        for received in [&b" x"[..], b"\ty", b"Return-Path: <>\r\n\r\n", b""] {
            let import = IncomingMessage::import(0, received.len(), received);
            assert_eq!(stored(import).as_bytes(), received);
        }
    }

    #[test]
    fn a_message_has_the_size_announced() {
        for (size, kind) in [
            (0, io::ErrorKind::InvalidData),
            (4, io::ErrorKind::InvalidData),
            (6, io::ErrorKind::UnexpectedEof),
        ] {
            let error = message(size, b"Hello").read().expect_err("refused");
            assert_eq!(error.kind(), kind);
        }
        assert!(message(5, b"Hello").read().is_ok());
        let error = message(1, b"").read().expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
