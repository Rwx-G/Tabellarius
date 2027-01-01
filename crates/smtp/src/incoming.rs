//! A message while it is received.

use std::slice::Iter;

use smtp_proto_tab::Error;
use smtp_proto_tab::request::receiver::{BdatReceiver, DataReceiver};
use tabellarius_store::{SpoolWriter, Spooled, StoreError};
use tabellarius_types::limits::{
    SMTP_EXCESS_BYTES_MAX, SMTP_RECEIVED_HEADERS_MAX, SMTP_TEXT_LINE_MAX_BYTES,
};

use crate::reply::Reply;
use crate::session::SharedEvent;
use crate::trace::ReceivedCounter;

/// How the peer sends the message.
enum Lines {
    /// After `DATA`.
    Dotted(DataReceiver),
    /// In the chunks of `BDAT`.
    Chunks(BdatReceiver),
}

impl Lines {
    fn refusal(&self) -> Option<&Error> {
        match self {
            Self::Dotted(receiver) => receiver.refusal(),
            Self::Chunks(receiver) => receiver.refusal(),
        }
    }
}

/// How far a message was read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    /// It goes on.
    More,
    /// The message ended, or its chunk; the refusal if there is one already.
    Ended(Option<Reply>),
    /// It is refused and no more of it is read, for the limit or the fault
    /// the event counts: what comes next is no command.
    Closed(Reply, SharedEvent),
}

/// Why the text of a message is not kept any more.
#[derive(Clone, Copy)]
enum Lost {
    /// It is refused whatever comes next.
    Refused,
    DiskFull,
    Failed,
}

/// A message being received. What is wrong with it does not stop the reading,
/// since the rest would be taken for commands, but nothing more is kept. A
/// bare CR or LF does stop it: servers disagree on where such a message ends,
/// and its end may never come.
///
/// The verdict is the same whatever the reads the stream was cut into: a bare
/// CR or LF outranks every other cause and ends the session wherever it is
/// seen; the others are given at the end of the message, of a chunk, or of
/// the bytes that may be read at most, and each is a property of the bytes up
/// to there.
pub(crate) struct Incoming {
    pub(crate) id: String,
    lines: Lines,
    max_size: usize,
    /// The bytes that may still be read.
    left: usize,
    size: usize,
    headers: ReceivedCounter,
    text: Result<SpoolWriter, Lost>,
    /// The bytes of it that are still to be kept: what comes after them is read,
    /// and dropped.
    kept_left: usize,
    /// What the last read gave of the message.
    part: Vec<u8>,
    /// Whether what was read so far ends with a whole line. Only CRLF has an LF.
    ends_with_line: bool,
}

impl Incoming {
    pub(crate) fn dotted(id: String, max_size: usize, writer: SpoolWriter) -> Self {
        let receiver = DataReceiver::new(SMTP_TEXT_LINE_MAX_BYTES);
        Self::new(id, Lines::Dotted(receiver), max_size, writer)
    }

    pub(crate) fn chunks(id: String, max_size: usize, writer: SpoolWriter) -> Self {
        let receiver = BdatReceiver::new(SMTP_TEXT_LINE_MAX_BYTES);
        Self::new(id, Lines::Chunks(receiver), max_size, writer)
    }

    fn new(id: String, lines: Lines, max_size: usize, writer: SpoolWriter) -> Self {
        Self {
            id,
            lines,
            max_size,
            left: max_size.saturating_add(SMTP_EXCESS_BYTES_MAX),
            size: 0,
            headers: ReceivedCounter::new(),
            text: Ok(writer),
            kept_left: usize::MAX,
            part: Vec::new(),
            ends_with_line: true,
        }
    }

    /// Keeps the first `most` bytes alone.
    pub(crate) fn keep_at_most(&mut self, most: usize) {
        self.kept_left = most;
    }

    pub(crate) const fn ends_with_line(&self) -> bool {
        self.ends_with_line
    }

    /// Starts a chunk of `size` bytes, or gives the refusal of one that is
    /// longer than what may still be read.
    pub(crate) fn start_chunk(&mut self, size: usize, is_last: bool) -> Result<(), Reply> {
        if size > self.left {
            return Err(self.refusal(None).unwrap_or(Reply::TOO_LARGE));
        }
        if let Lines::Chunks(receiver) = &mut self.lines {
            receiver.start_chunk(size, is_last);
        }
        Ok(())
    }

    /// Takes the message from `bytes`, up to its end or that of its chunk.
    pub(crate) async fn take(&mut self, bytes: &mut Iter<'_, u8>) -> Progress {
        let unread = bytes.as_slice();
        let (allowed, beyond) = unread.split_at(unread.len().min(self.left));
        let mut allowed = allowed.iter();
        self.part.clear();
        let verdict = match &mut self.lines {
            Lines::Dotted(receiver) => receiver.ingest(&mut allowed, &mut self.part),
            Lines::Chunks(receiver) => receiver.ingest(&mut allowed, &mut self.part),
        };
        let rest = allowed.as_slice().len() + beyond.len();
        self.left -= unread.len() - rest;
        *bytes = unread[unread.len() - rest..].iter();

        self.headers.read(&self.part);
        self.size += self.part.len();
        if let Some(last) = self.part.last() {
            self.ends_with_line = *last == b'\n';
        }
        self.keep().await;
        let has_ended = verdict != Err(Error::NeedsMoreData);
        let malformed = if has_ended {
            verdict.as_ref().err()
        } else {
            self.lines.refusal()
        };
        if malformed == Some(&Error::InvalidFraming) {
            Progress::Closed(Reply::MALFORMED_MESSAGE, SharedEvent::InvalidFraming)
        } else if has_ended {
            Progress::Ended(self.refusal(malformed))
        } else if self.left > 0 {
            Progress::More
        } else {
            let reply = self.refusal(malformed).unwrap_or(Reply::TOO_LARGE);
            Progress::Closed(reply, SharedEvent::TooManyBytes)
        }
    }

    /// Adds what was read last to the text, unless the message is refused
    /// already.
    async fn keep(&mut self) {
        let Ok(writer) = &mut self.text else {
            return;
        };
        let is_refused = self.lines.refusal().is_some()
            || self.size > self.max_size
            || self.headers.count() > SMTP_RECEIVED_HEADERS_MAX;
        let kept = &self.part[..self.part.len().min(self.kept_left)];
        self.kept_left -= kept.len();
        if is_refused {
            self.text = Err(Lost::Refused);
        } else if let Err(error) = writer.append(kept).await {
            self.text = Err(lost(&self.id, &error));
        }
    }

    /// What the message is refused with, `malformed` being what is wrong
    /// with its lines: one of them is too long, since a bare CR or LF never
    /// comes here. What the sender can never mend comes before a fault
    /// of the server, which it would take for a reason to try again.
    fn refusal(&self, malformed: Option<&Error>) -> Option<Reply> {
        if malformed.is_some() {
            Some(Reply::TEXT_LINE_TOO_LONG)
        } else if self.size > self.max_size {
            Some(Reply::TOO_LARGE)
        } else if self.headers.count() > SMTP_RECEIVED_HEADERS_MAX {
            Some(Reply::LOOP)
        } else {
            self.text.as_ref().err().map(|lost| lost.reply())
        }
    }

    /// The refusal known before the end.
    pub(crate) fn refusal_so_far(&self) -> Option<Reply> {
        self.refusal(self.lines.refusal())
    }

    /// The text, once the end came and nothing is wrong with it.
    pub(crate) async fn finish(self) -> Result<Spooled, Reply> {
        let writer = self.text.map_err(Lost::reply)?;
        let finished = writer.finish().await;
        finished.map_err(|error| lost(&self.id, &error).reply())
    }
}

impl Lost {
    const fn reply(self) -> Reply {
        match self {
            Self::DiskFull => Reply::DISK_FULL,
            Self::Refused | Self::Failed => Reply::NOT_NOW,
        }
    }
}

fn lost(id: &str, error: &StoreError) -> Lost {
    tracing::warn!(id, %error, "a message could not be kept while it was received");
    if error.is_disk_full() {
        Lost::DiskFull
    } else {
        Lost::Failed
    }
}
