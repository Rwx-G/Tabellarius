//! The bytes of a message: those the caller hands over, then those stored.

use std::io::{self, Read, Write};
use std::sync::Arc;

use tabellarius_types::peer::OriginalClient;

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
    /// The client it came from, as far as it is known.
    pub(crate) client: OriginalClient,
    pub(crate) received_at_unix_ms: i64,
    size: usize,
    received: Box<dyn Read + Send>,
}

impl IncomingMessage {
    /// Mail somebody sent: the `size` bytes that `received` gives, stored as
    /// they are below `return_path`, then `trace`, in order. A `Return-Path`
    /// among the bytes is only one more header the sender wrote. The server
    /// received them at `received_at_unix_ms` (UTC Unix milliseconds) from
    /// `client`, which is kept beside the message: neither a header nor an
    /// error names it.
    ///
    /// When the bytes begin with a space or a tab, an empty line goes
    /// between the two: they would continue the last trace header otherwise,
    /// and say something in the name of the server.
    pub fn mail(
        return_path: &ReturnPath,
        trace: &[TraceHeader],
        client: OriginalClient,
        received_at_unix_ms: i64,
        size: usize,
        received: impl Read + Send + 'static,
    ) -> Self {
        Self {
            origin: Origin::Mail,
            trace: trace_of_mail(return_path, trace),
            client,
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
            trace: trace_of_mail(&ReturnPath::null(), &[]),
            client: OriginalClient::default(),
            received_at_unix_ms: written_at_unix_ms,
            size,
            received: Box::new(written),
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
            client: OriginalClient::default(),
            received_at_unix_ms,
            size,
            received: Box::new(source),
        }
    }

    /// How many bytes are stored at most.
    pub(crate) fn stored_size(&self) -> usize {
        stored_size(&self.trace, self.size)
    }

    /// The bytes to store. Fails when there are not as many as announced:
    /// the memory was counted for that number.
    pub(crate) fn read(self) -> io::Result<Vec<u8>> {
        let mut assembly = Assembly::new(&self.trace, self.size)?;
        let mut received = self.received;
        io::copy(&mut received, &mut assembly)?;
        assembly.finish()
    }
}

/// The trace headers of mail, in order.
pub(crate) fn trace_of_mail(return_path: &ReturnPath, trace: &[TraceHeader]) -> String {
    let headers = trace.iter().map(TraceHeader::as_text);
    std::iter::once(return_path.as_text())
        .chain(headers)
        .collect()
}

/// How many bytes are stored at most of a message of `size` bytes below
/// `trace`: an empty line may go between the two.
pub(crate) fn stored_size(trace: &str, size: usize) -> usize {
    let trace = match trace.len() {
        0 => 0,
        trace => trace + EMPTY_LINE.len(),
    };
    trace.saturating_add(size)
}

/// Puts the bytes to store together from those of a message, wherever they
/// are read from: every copy of a message is made here.
pub(crate) struct Assembly {
    stored: Vec<u8>,
    has_trace: bool,
    is_begun: bool,
    /// The bytes of the message still to come.
    left: usize,
}

impl Assembly {
    /// For a message of `size` bytes, below `trace`. Takes all the memory it
    /// needs.
    pub(crate) fn new(trace: &str, size: usize) -> io::Result<Self> {
        let mut stored = Vec::new();
        stored.try_reserve_exact(stored_size(trace, size))?;
        stored.extend_from_slice(trace.as_bytes());
        Ok(Self {
            stored,
            has_trace: !trace.is_empty(),
            is_begun: false,
            left: size,
        })
    }

    /// The bytes to store, once the whole message was written.
    pub(crate) fn finish(self) -> io::Result<Vec<u8>> {
        if self.left > 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(self.stored)
    }
}

impl Write for Assembly {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.left = self
            .left
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::InvalidData)?;
        if let (false, [first, ..]) = (self.is_begun, bytes) {
            self.is_begun = true;
            if self.has_trace && matches!(first, b' ' | b'\t') {
                self.stored.extend_from_slice(EMPTY_LINE);
            }
        }
        self.stored.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads as many bytes as were announced, and fails when there are fewer or
/// more: a message is kept whole or not at all.
pub(crate) struct Announced<R> {
    received: R,
    left: u64,
}

impl<R> Announced<R> {
    pub(crate) fn new(received: R, size: u64) -> Self {
        Self {
            received,
            left: size,
        }
    }
}

impl<R: Read> Read for Announced<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // One more than announced is enough to know.
        let most = usize::try_from(self.left.max(1)).unwrap_or(usize::MAX);
        let most = most.min(buffer.len());
        let read = self.received.read(&mut buffer[..most])?;
        match (read, self.left) {
            (0, 0) => Ok(0),
            (0, _) => Err(io::ErrorKind::UnexpectedEof.into()),
            (_, 0) => Err(io::ErrorKind::InvalidData.into()),
            (read, left) => {
                self.left = left.saturating_sub(read as u64);
                Ok(read)
            }
        }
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
        let (path, client) = (ReturnPath::null(), OriginalClient::default());
        IncomingMessage::mail(&path, &[], client, 0, size, received)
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
        let (path, client) = (ReturnPath::null(), OriginalClient::default());
        let message = IncomingMessage::mail(&path, &trace, client, 0, size, &received[..]);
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
            let (path, client) = (ReturnPath::null(), OriginalClient::default());
            let slow = IncomingMessage::mail(&path, &[], client, 0, size, OneByOne(received));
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

    #[test]
    fn what_is_kept_until_the_copies_are_made_has_the_size_announced() {
        let read = |size| {
            let mut read = Vec::new();
            Announced::new(OneByOne(b"Hello"), size)
                .read_to_end(&mut read)
                .map(|_| read)
        };
        assert_eq!(read(5).expect("read"), b"Hello");
        for (size, kind) in [
            (0, io::ErrorKind::InvalidData),
            (4, io::ErrorKind::InvalidData),
            (6, io::ErrorKind::UnexpectedEof),
        ] {
            assert_eq!(read(size).expect_err("refused").kind(), kind);
        }
    }
}
