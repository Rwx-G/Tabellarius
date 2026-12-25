//! The bytes of a part of a message, read from its blob.

use tabellarius_mime::{Decoding, Stretches};
use tabellarius_store::{MessageBytes, MessagePart, PartSource, StoreError};

/// The bytes of a blob, as `mime` reads them.
pub(crate) struct Blob<'a, 'b>(pub(crate) &'a mut MessageBytes<'b>);

impl Stretches for Blob<'_, '_> {
    type Error = StoreError;

    fn at(&mut self, position: u64) -> Result<&[u8], StoreError> {
        self.0.at(position)
    }
}

/// The body of `part`, decoded: as it is in an encoding nobody knows, which is
/// what a client can still make something of. `None` for a part of a message
/// that is itself encoded: that message is one file.
pub(crate) fn decoding(part: &MessagePart) -> Option<Decoding> {
    if part.source != PartSource::Blob {
        return None;
    }
    let body = part.body.clone();
    Some(Decoding::new(&part.encoding, body.clone()).unwrap_or_else(|| Decoding::raw(body)))
}
