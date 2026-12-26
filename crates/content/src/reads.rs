//! The bytes of a part of a message, read from its blob.

use tabellarius_crypto::BlobId;
use tabellarius_mime::{Decoding, Stretches};
use tabellarius_store::{MessageBytes, MessagePart, PartSource, Store, StoreError};

use crate::token::Principal;

/// The bytes of a blob, as `mime` reads them.
pub(crate) struct Blob<'a, 'b>(pub(crate) &'a mut MessageBytes<'b>);

impl Stretches for Blob<'_, '_> {
    type Error = StoreError;

    fn at(&mut self, position: u64) -> Result<&[u8], StoreError> {
        self.0.at(position)
    }
}

/// What `look` makes of the blob `id` of `size` bytes, a message of `principal`.
/// `place` is what counts its memory.
pub(crate) async fn look_at<P: Send + 'static, T: Send + 'static>(
    store: &Store,
    principal: Principal,
    (id, size): (BlobId, u64),
    place: P,
    look: impl FnOnce(&mut MessageBytes<'_>, P) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    match principal {
        Principal::Account(account) => {
            let place = std::future::ready(place);
            store.look_at_blob(account, id, size, place, look).await
        }
        Principal::ShadowSample => store.look_at_shadow_blob(id, size, place, look).await,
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
