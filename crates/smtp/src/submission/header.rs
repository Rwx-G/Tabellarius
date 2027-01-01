//! The header of a message that is submitted: read from the spool, checked, and
//! written again above the rest of the message.

use std::io::{self, Chain, Cursor, Read};
use std::net::IpAddr;
use std::sync::Arc;

use tabellarius_crypto::{CHUNK_LEN, TAG_LEN};
use tabellarius_identity::SendingIdentity;
use tabellarius_mime::OutgoingHeader;
use tabellarius_store::{SpoolReader, Spooled, StoreError};
use tabellarius_types::limits::{
    OUTGOING_HEADER_GROWTH, OUTGOING_HEADER_MAX_BYTES, OUTGOING_HEADERS_BYTES,
};
use tabellarius_types::utc::Rfc5322;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

use super::reply;
use super::server::SubmissionEvent;
use crate::reply::Reply;

const CRLF: &[u8] = b"\r\n";

/// What is read at once to find the end of a header.
const PIECE: usize = 4 * 1024;

/// What reading takes beside the header: a piece, and the chunk of the file it
/// is in.
const READING: usize = PIECE + CHUNK_LEN + TAG_LEN;

const _: () = assert!(
    OUTGOING_HEADER_GROWTH * OUTGOING_HEADER_MAX_BYTES + READING <= OUTGOING_HEADERS_BYTES,
    "the longest header would wait for ever"
);

/// A message to send: its header written again, then the rest as it came, with
/// the end of its last line. Each [`SubmittedText::reader`] reads it from its
/// start.
#[derive(Clone)]
pub struct SubmittedText {
    header: Arc<[u8]>,
    /// The message as it came.
    message: Spooled,
    /// How long its header was there.
    replaced: usize,
    /// What its last line lacks.
    end: &'static [u8],
    _room: Arc<OwnedSemaphorePermit>,
}

/// Reads a [`SubmittedText`].
pub struct SubmittedReader {
    /// What is left to pass over of the header as it came.
    replaced: usize,
    header: Cursor<Arc<[u8]>>,
    rest: Chain<SpoolReader, &'static [u8]>,
}

impl SubmittedText {
    /// How many bytes it has.
    pub fn size(&self) -> usize {
        self.header.len() + self.message.size() - self.replaced + self.end.len()
    }

    /// Reads it from its start, as [`Spooled::reader`] does: it may block.
    pub fn reader(&self) -> SubmittedReader {
        SubmittedReader {
            replaced: self.replaced,
            header: Cursor::new(Arc::clone(&self.header)),
            rest: self.message.reader().chain(self.end),
        }
    }
}

impl Read for SubmittedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.header.read(buffer)?;
        if read > 0 || buffer.is_empty() {
            return Ok(read);
        }
        if self.replaced > 0 {
            let passed = (&mut self.rest).take(self.replaced as u64);
            let passed = io::copy(&mut { passed }, &mut io::sink())?;
            if passed != self.replaced as u64 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.replaced = 0;
        }
        self.rest.read(buffer)
    }
}

/// A message that came in whole, and what is to be written in its header.
pub(super) struct Came<'a> {
    pub(super) id: &'a str,
    pub(super) at_unix_ms: i64,
    pub(super) message: &'a Spooled,
    pub(super) ends_with_line: bool,
    pub(super) client: IpAddr,
    /// When it has waited long enough.
    pub(super) given_up_at: Instant,
}

/// Why a message is not sent, and what that counts as, apart from a message.
pub(super) type Refused = (Reply, Option<SubmissionEvent>);

/// Reads the header of what `came`, checks that `identity` may send as its
/// `From`, and writes it again. Waits while `rooms` has none for it.
pub(super) async fn rewritten(
    came: Came<'_>,
    identity: &SendingIdentity,
    rooms: &Arc<Semaphore>,
) -> Result<SubmittedText, Refused> {
    let of_header = |reply| (reply, Some(SubmissionEvent::HeaderRefused));
    let cannot_read = |error: StoreError| {
        tracing::warn!(id = came.id, %error, "the header of a message could not be read");
        (Reply::NOT_NOW, None)
    };
    let length = {
        let _room = room(rooms, READING, came.given_up_at).await?;
        header_length(came.message).await.map_err(cannot_read)?
    };
    let length = length.ok_or_else(|| of_header(reply::HEADER_TOO_LONG))?;
    let needed = OUTGOING_HEADER_GROWTH * length + READING;
    let mut room = room(rooms, needed, came.given_up_at).await?;
    let header = {
        let (_, header, ()) =
            (came.message.reader().piece(length, ()).await).map_err(cannot_read)?;
        let header =
            OutgoingHeader::read(&header).map_err(|why| of_header(Reply::invalid_header(why)))?;
        let mut senders = identity.attributes.senders.iter();
        let sender = senders.find(|sender| sender.allows(header.from()));
        let refused = (reply::FROM_NOT_ALLOWED, Some(SubmissionEvent::FromRefused));
        let domain = sender.ok_or(refused)?.domain();
        let message_id = format!("<{}@{domain}>", came.id);
        let date = Rfc5322(came.at_unix_ms).to_string();
        header.written(came.client, &date, &message_id)
    };
    let header: Arc<[u8]> = header.into();
    // What reading took is free again.
    let kept = room.split(header.len().min(room.num_permits()));
    Ok(SubmittedText {
        // A message that is a header alone ends with it, whose last line does.
        end: match came.ends_with_line || length == came.message.size() {
            true => b"",
            false => CRLF,
        },
        header,
        message: came.message.clone(),
        replaced: length,
        _room: Arc::new(kept.unwrap_or(room)),
    })
}

/// `bytes` of `rooms`, once there are as many, until `given_up_at`.
async fn room(
    rooms: &Arc<Semaphore>,
    bytes: usize,
    given_up_at: Instant,
) -> Result<OwnedSemaphorePermit, Refused> {
    let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
    let room = Arc::clone(rooms).acquire_many_owned(bytes);
    match timeout_at(given_up_at, room).await {
        Ok(Ok(room)) => Ok(room),
        Ok(Err(_)) | Err(_) => Err((Reply::NOT_NOW, None)),
    }
}

/// How long the header of `message` is, its empty line included, or all of a
/// message without one. None past [`OUTGOING_HEADER_MAX_BYTES`].
async fn header_length(message: &Spooled) -> Result<Option<usize>, StoreError> {
    let mut reader = message.reader();
    let (mut length, mut is_line_start) = (0, true);
    // Only CRLF has a CR, and an empty line is one alone.
    let mut is_ending = false;
    while length <= OUTGOING_HEADER_MAX_BYTES {
        let (rest, piece, ()) = reader.piece(PIECE, ()).await?;
        reader = rest;
        if piece.is_empty() {
            return Ok(Some(length));
        }
        for byte in piece {
            length += 1;
            if is_ending {
                return Ok((length <= OUTGOING_HEADER_MAX_BYTES).then_some(length));
            }
            is_ending = is_line_start && byte == b'\r';
            is_line_start = byte == b'\n';
        }
    }
    Ok(None)
}
