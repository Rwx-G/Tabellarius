//! Reads a stored message once more.

use std::future::ready;
use std::sync::Arc;

use tabellarius_store::{MessageRow, MessageText, Store, StoreError};
use tabellarius_types::id::AccountId;

use crate::metadata;
use crate::pipeline::Delivery;

/// What the message of `bytes` says of itself, what would not fit in its row
/// included.
pub fn read_message(bytes: &[u8]) -> MessageText {
    let fields = metadata::fields(tabellarius_mime::read(bytes));
    MessageText {
        message_id: fields.message_id,
        details: fields.details,
    }
}

impl Delivery {
    /// What `look` makes of the message `row` names and of its bytes, with all
    /// it says of itself: the row of a message leaves out what does not fit
    /// ([`Partial::Row`](tabellarius_store::Partial::Row)).
    ///
    /// The whole message is read in memory, under a turn of the deliveries.
    /// One message is at a time, whoever asks, so that mail never waits for
    /// more than that one. `look` runs under the turn, and is to give
    /// something small.
    pub async fn read_again<T: Send + 'static>(
        &self,
        store: &Store,
        account: AccountId,
        row: &MessageRow,
        look: impl FnOnce(&MessageText, &[u8]) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let alone = Arc::clone(&self.reading_again).acquire_owned().await;
        let alone = alone.map_err(|_| StoreError::Closed)?;
        let size = usize::try_from(row.size).unwrap_or(usize::MAX);
        let turn = self.turns.next(size).await.ok_or(StoreError::Closed)?;
        let read = store.look_at_bytes(account, row, ready(turn), move |bytes, turn| {
            let mut whole = Vec::with_capacity(size);
            loop {
                let stretch = bytes.at(whole.len() as u64)?;
                if stretch.is_empty() {
                    break;
                }
                whole.extend_from_slice(stretch);
            }
            let text = read_message(&whole);
            let looked = look(&text, &whole);
            // Kept by the job, which goes on when its caller is dropped.
            drop((text, whole));
            drop((turn, alone));
            looked
        });
        read.await
    }
}
