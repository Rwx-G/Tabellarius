//! The bytes of a message: those the caller hands over, then those stored.

use std::io::{self, Read, Write};
use std::ops::Range;
use std::sync::Arc;

use tabellarius_mime::Unclaimed;
use tabellarius_spam::{Authentication, Envelope, Refusals};
use tabellarius_types::host::DomainName;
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
    /// What came with it: the client, as far as it is known, and when.
    pub(crate) envelope: Envelope,
    /// Whether the spam filter may refuse it.
    pub(crate) refusals: Refusals,
    /// Asked before anything of it is committed.
    pub(crate) may_be_stored: MayBeStored,
    pub(crate) body: Body,
}

/// The bytes of a message, and the trace headers put before them.
pub(crate) struct Body {
    trace: String,
    size: usize,
    received: Box<dyn Read + Send>,
}

/// Whether a message may still be stored, asked once, when it is judged and
/// read to its end. Whoever answers yes waits for the end of the delivery.
pub type MayBeStored = Box<dyn FnOnce() -> bool + Send>;

impl IncomingMessage {
    fn new(
        origin: Origin,
        trace: String,
        envelope: Envelope,
        size: usize,
        received: Box<dyn Read + Send>,
    ) -> Self {
        Self {
            origin,
            envelope,
            refusals: match origin {
                Origin::Mail | Origin::Import => Refusals::Made,
                Origin::Notification => Refusals::Withheld,
            },
            may_be_stored: Box::new(|| true),
            body: Body {
                trace,
                size,
                received,
            },
        }
    }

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
        let envelope = Envelope {
            client,
            received_at_unix_ms,
            ..Envelope::default()
        };
        Self::new(
            Origin::Mail,
            trace_of_mail(return_path, trace),
            envelope,
            size,
            Box::new(received),
        )
    }

    /// The same, with all the peer said for the spam filter, which may refuse
    /// it if `refusals` says so. Nothing of it is stored unless
    /// `may_be_stored` says that it may be.
    pub(crate) fn received(
        trace: String,
        envelope: Envelope,
        refusals: Refusals,
        may_be_stored: MayBeStored,
        size: usize,
        received: impl Read + Send + 'static,
    ) -> Self {
        Self {
            refusals,
            may_be_stored,
            ..Self::new(Origin::Mail, trace, envelope, size, Box::new(received))
        }
    }

    /// A message the server wrote itself at `written_at_unix_ms`, about
    /// which nobody wants a report: its `Return-Path` is the null one.
    pub fn notification(
        written_at_unix_ms: i64,
        size: usize,
        written: impl Read + Send + 'static,
    ) -> Self {
        let envelope = Envelope {
            received_at_unix_ms: written_at_unix_ms,
            ..Envelope::default()
        };
        Self::new(
            Origin::Notification,
            trace_of_mail(&ReturnPath::null(), &[]),
            envelope,
            size,
            Box::new(written),
        )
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
        let envelope = Envelope {
            received_at_unix_ms,
            ..Envelope::default()
        };
        Self::new(
            Origin::Import,
            String::new(),
            envelope,
            size,
            Box::new(source),
        )
    }

    /// How many bytes are stored at most.
    pub(crate) fn stored_size(&self) -> usize {
        stored_size(&self.body.trace, self.body.size)
    }
}

impl Body {
    /// The `size` bytes that `received` gives, below `trace`.
    pub(crate) fn new(trace: String, size: usize, received: impl Read + Send + 'static) -> Self {
        Self {
            trace,
            size,
            received: Box::new(received),
        }
    }

    /// The bytes to store. Fails when there are not as many as announced:
    /// the memory was counted for that number.
    pub(crate) fn read(self) -> io::Result<Assembled> {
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

/// The bytes of a message below its trace headers.
pub(crate) struct Assembled {
    pub(crate) bytes: Vec<u8>,
    /// Where what was received starts.
    pub(crate) received_from: usize,
    /// Whether the fields of the message continue those of the trace: they do
    /// not when it begins with a blank.
    pub(crate) has_fields: bool,
}

/// Puts the bytes to store together from those of a message, wherever they
/// are read from: every copy of a message is made here.
pub(crate) struct Assembly {
    stored: Vec<u8>,
    trace: usize,
    is_begun: bool,
    /// Whether an empty line went between the trace and the message.
    is_apart: bool,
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
            trace: trace.len(),
            is_begun: false,
            is_apart: false,
            left: size,
        })
    }

    /// The bytes to store, once the whole message was written.
    pub(crate) fn finish(self) -> io::Result<Assembled> {
        if self.left > 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let apart = if self.is_apart { EMPTY_LINE.len() } else { 0 };
        Ok(Assembled {
            bytes: self.stored,
            received_from: self.trace + apart,
            has_fields: !self.is_apart,
        })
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
            if self.trace > 0 && matches!(first, b' ' | b'\t') {
                self.is_apart = true;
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

/// What changes in the header of a message once it was judged.
#[derive(Clone, Copy)]
pub(crate) enum Amendment<'a> {
    /// Nothing. It was not judged: the server wrote it, or an identity
    /// submitted it, and then `OutgoingHeader::written` of `mime` has taken out
    /// what the application says the server found.
    None,
    /// The server says who sent it, and what others say in its name goes.
    Authenticated(&'a Authentication),
    /// What was found of who sent it is lost, and with it the name the server
    /// had then: whatever says who sent it goes.
    Lost,
}

/// The bytes a delivery stores, made from those it read without a copy: the
/// header of the server is put in, and the forged ones are passed over.
#[derive(Clone)]
pub(crate) struct AmendedBytes {
    bytes: StoredBytes,
    /// The header, and where it goes: below the `Return-Path`, above the
    /// `Received`.
    added: Arc<str>,
    added_at: usize,
    /// Where the fields of the client start, some of which go. None when they
    /// all stay.
    received_from: Option<usize>,
    /// Whose name the ones that go take. None for any.
    host: Option<DomainName>,
}

impl AmendedBytes {
    /// The bytes read, amended, with how many bytes were added and how many
    /// passed over.
    pub(crate) fn new(
        bytes: StoredBytes,
        received_from: usize,
        has_fields: bool,
        amendment: Amendment<'_>,
    ) -> (Self, usize, usize) {
        let trace = &bytes.as_ref()[..received_from];
        let (added, host) = match amendment {
            Amendment::Authenticated(found) => (found.header(), Some(found.mail_host().clone())),
            Amendment::None | Amendment::Lost => ("", None),
        };
        let line = trace.iter().position(|&byte| byte == b'\n');
        let is_amended = !matches!(amendment, Amendment::None);
        let amended = Self {
            added: added.into(),
            added_at: line.map_or(0, |end| end + 1),
            received_from: (is_amended && has_fields).then_some(received_from),
            host,
            bytes,
        };
        let mut kept = 0;
        let mut pieces = amended.pieces();
        while let Some(piece) = pieces.next(amended.bytes.as_ref(), amended.host.as_ref()) {
            kept += piece.len();
        }
        let removed = amended.bytes.as_ref().len() - kept;
        (amended, added.len(), removed)
    }

    fn pieces(&self) -> Pieces {
        match self.received_from {
            Some(from) => Pieces::Trace(from),
            None => Pieces::Rest(0),
        }
    }

    pub(crate) fn reader(&self) -> AmendedReader {
        AmendedReader {
            pieces: self.pieces(),
            from: self.clone(),
            piece: 0..0,
            added: 0,
        }
    }
}

/// What is left to give of the bytes that were read.
enum Pieces {
    /// The trace headers, which end there, then the message.
    Trace(usize),
    Message(Unclaimed),
    /// All of it from there on.
    Rest(usize),
}

impl Pieces {
    fn next(&mut self, bytes: &[u8], host: Option<&DomainName>) -> Option<Range<usize>> {
        match self {
            Self::Trace(end) => {
                let end = *end;
                *self = Self::Message(Unclaimed::from(end));
                if end == 0 {
                    return self.next(bytes, host);
                }
                Some(0..end)
            }
            Self::Message(unclaimed) => unclaimed.next(bytes, host),
            Self::Rest(start) => {
                let piece = *start..bytes.len();
                *start = bytes.len();
                (!piece.is_empty()).then_some(piece)
            }
        }
    }
}

/// Reads [`AmendedBytes`] from their start.
pub(crate) struct AmendedReader {
    from: AmendedBytes,
    pieces: Pieces,
    /// What is left of the piece being read.
    piece: Range<usize>,
    /// How much of the added header was read.
    added: usize,
}

impl Read for AmendedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let bytes = self.from.bytes.as_ref();
        if self.piece.is_empty() {
            let next = self.pieces.next(bytes, self.from.host.as_ref());
            self.piece = next.unwrap_or(bytes.len()..bytes.len());
        }
        let added = &self.from.added.as_bytes()[self.added..];
        let at = self.from.added_at;
        let is_before = self.piece.start < at;
        let next = if !is_before && !added.is_empty() {
            added
        } else {
            let end = if is_before {
                self.piece.end.min(at)
            } else {
                self.piece.end
            };
            &bytes[self.piece.start..end]
        };
        let read = next.len().min(buffer.len());
        buffer[..read].copy_from_slice(&next[..read]);
        if !is_before && !added.is_empty() {
            self.added += read;
        } else {
            self.piece.start += read;
        }
        Ok(read)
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
        let stored = message.body.read().expect("read").bytes;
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
            let error = message(size, b"Hello")
                .body
                .read()
                .map(drop)
                .expect_err("refused");
            assert_eq!(error.kind(), kind);
        }
        assert!(message(5, b"Hello").body.read().is_ok());
        let error = message(1, b"").body.read().map(drop).expect_err("refused");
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
