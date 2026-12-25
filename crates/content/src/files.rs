//! What is sent: a file or a picture, decoded as it goes, or a page that is
//! made. One piece at a time, each read once the one before it went out, so
//! that a reader who takes long holds little.

use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes, Frame, SizeHint};
use tabellarius_crypto::BlobId;
use tabellarius_mime::{Decoding, GifFrames};
use tabellarius_store::{SpoolReader, Store, StoreError};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    CONTENT_FILE_BYTES, CONTENT_IMAGE_PIXELS_MAX, CONTENT_PIECE_BYTES,
};

use crate::reads::Blob;
use crate::shares::{Memory, Place, Sent};

/// The memory of an answer and its places.
pub(crate) struct AnswerMemory {
    memory: Mutex<Box<dyn Memory>>,
    _sent: Sent,
    _answer: Place,
}

impl AnswerMemory {
    pub(crate) fn new(memory: Box<dyn Memory>, sent: Sent, answer: Place) -> Self {
        Self {
            memory: Mutex::new(memory),
            _sent: sent,
            _answer: answer,
        }
    }

    /// Gives back what only the start of an answer takes.
    pub(crate) fn is_started(&self) {
        let mut memory = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        memory.shrink_to(CONTENT_FILE_BYTES);
    }
}

/// Where a file is, and how far it was read.
#[derive(Clone)]
pub(crate) struct Reader {
    pub(crate) store: Arc<Store>,
    pub(crate) account: AccountId,
    pub(crate) blob: BlobId,
    /// The bytes of the blob.
    pub(crate) size: u64,
    pub(crate) decoding: Decoding,
    /// Held by each job too, which goes on when its answer is given up.
    pub(crate) memory: Arc<AnswerMemory>,
}

impl Reader {
    /// The next bytes, no more than `most`: none at the end alone. Each comes
    /// from a chunk of the blob that authenticated.
    pub(crate) async fn read(&mut self, most: usize) -> Result<Vec<u8>, StoreError> {
        let mut decoding = self.decoding;
        let memory = Arc::clone(&self.memory);
        let looked = self.store.look_at_blob(
            self.account,
            self.blob,
            self.size,
            std::future::ready(memory),
            move |bytes, _memory| {
                let mut piece = Vec::with_capacity(most);
                let mut blob = Blob(bytes);
                while piece.len() < most
                    && decoding.decode(&mut blob, most - piece.len(), &mut piece)? > 0
                {
                }
                Ok((piece, decoding))
            },
        );
        let (piece, decoding) = looked.await?;
        self.decoding = decoding;
        Ok(piece)
    }
}

/// Where the pieces of an answer come from.
pub(crate) enum Source {
    Part(Reader),
    /// A page that is made, in memory.
    Made(Bytes, Arc<AnswerMemory>),
    /// A page that is made, in the spool.
    Page(SpoolReader, Arc<AnswerMemory>),
}

impl Source {
    /// The next piece, empty at the end alone.
    async fn read(self) -> Result<(Self, Vec<u8>), StoreError> {
        match self {
            Self::Part(mut reader) => {
                let piece = reader.read(CONTENT_PIECE_BYTES).await?;
                Ok((Self::Part(reader), piece))
            }
            Self::Made(mut page, memory) => {
                let piece = page.split_to(page.len().min(CONTENT_PIECE_BYTES));
                Ok((Self::Made(page, memory), piece.to_vec()))
            }
            Self::Page(reader, memory) => {
                let (reader, piece, memory) = reader.piece(CONTENT_PIECE_BYTES, memory).await?;
                Ok((Self::Page(reader, memory), piece))
            }
        }
    }
}

type Reading = Pin<Box<dyn Future<Output = Result<(Source, Vec<u8>), StoreError>> + Send>>;

/// What is asked while an answer is sent, before each piece.
pub(crate) trait Watch: Send {
    /// Whether the messages of the account may still be read.
    fn may_go_on(&self) -> bool;

    /// Told why a piece could not be read.
    fn failed(&self, error: &StoreError);
}

/// The bytes of an answer. When a piece cannot be read, or may not any more, the
/// body fails, which cuts the connection: it never ends as if it were whole.
pub(crate) struct FileBody<W> {
    next: Next,
    /// The bytes still to come, when they are known.
    left: Option<u64>,
    /// Of a GIF: its frames so far.
    frames: Option<GifFrames>,
    watch: W,
}

enum Next {
    Piece(Vec<u8>, Source),
    Reading(Reading),
    Over,
}

/// The answer is not sent to its end.
#[derive(Debug)]
pub(crate) struct Cut;

impl std::fmt::Display for Cut {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the content is not sent to its end")
    }
}

impl std::error::Error for Cut {}

impl<W: Watch> FileBody<W> {
    /// The rest of `reader` after `first`, which was read from it.
    pub(crate) fn of_a_part(
        first: Vec<u8>,
        reader: Reader,
        length: Option<u64>,
        is_gif: bool,
        watch: W,
    ) -> Self {
        reader.memory.is_started();
        Self {
            next: Next::Piece(first, Source::Part(reader)),
            left: length,
            frames: is_gif.then(GifFrames::default),
            watch,
        }
    }

    /// The page of `length` bytes that `page` has.
    pub(crate) fn of_a_page(page: Source, length: u64, watch: W) -> Self {
        Self {
            next: Self::start(page),
            left: Some(length),
            frames: None,
            watch,
        }
    }

    fn start(source: Source) -> Next {
        Next::Reading(Box::pin(source.read()))
    }

    /// Whether `piece` may be sent: what a GIF says of its frames comes with
    /// them.
    fn may_send(&mut self, piece: &[u8]) -> bool {
        let is_small = self.frames.as_mut().is_none_or(|frames| {
            frames.read(piece);
            frames.pixels() <= CONTENT_IMAGE_PIXELS_MAX
        });
        is_small && self.watch.may_go_on()
    }
}

impl<W: Watch + Unpin> Body for FileBody<W> {
    type Data = Bytes;
    type Error = Cut;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Cut>>> {
        let (piece, source) = match std::mem::replace(&mut self.next, Next::Over) {
            Next::Over => return Poll::Ready(None),
            Next::Piece(piece, source) => (piece, source),
            Next::Reading(mut reading) => {
                let Poll::Ready(read) = reading.as_mut().poll(context) else {
                    self.next = Next::Reading(reading);
                    return Poll::Pending;
                };
                match read {
                    Ok((source, piece)) => (piece, source),
                    Err(error) => {
                        self.watch.failed(&error);
                        return Poll::Ready(Some(Err(Cut)));
                    }
                }
            }
        };
        if !self.may_send(&piece) {
            return Poll::Ready(Some(Err(Cut)));
        }
        if let Some(left) = &mut self.left {
            *left = left.saturating_sub(piece.len() as u64);
        }
        if piece.is_empty() {
            return Poll::Ready(None);
        }
        // The next one is read when it is asked for.
        self.next = Self::start(source);
        Poll::Ready(Some(Ok(Frame::data(piece.into()))))
    }

    fn size_hint(&self) -> SizeHint {
        self.left.map(SizeHint::with_exact).unwrap_or_default()
    }
}
