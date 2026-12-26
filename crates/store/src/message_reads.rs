//! What a protocol that gives messages to a client reads of them: their rows,
//! a few at a time, and what they say of themselves or their bytes, from any
//! place, one chunk at a time.
//!
//! Nothing here outlives one job of the blocking pool: no connection and no
//! file is open while a client is waited for.

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::OptionalExtension;
use rusqlite::types::Type;
use tabellarius_crypto::{BlobError, BlobId, BlobReader, Keyring};
use tabellarius_types::id::{AccountId, MailboxId, MessageId};
use tabellarius_types::limits::MAIL_SLICE_TEXT_BYTES;

use crate::Store;
use crate::blobs::{account_blob_relative, account_blob_root, blob_error};
use crate::database::DatabaseName;
use crate::deliver_message::unreadable;
use crate::error::StoreError;
use crate::mail_change::{id_at, number};
use crate::mail_views::MessageFlags;
use crate::message::MessageDetails;
use crate::pool::OnPool;
use crate::tree::{self, FileAccess};

/// The row of a message in a Mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageRow {
    /// Its UID there and its flags.
    pub flags: MessageFlags,
    /// The message.
    pub message: MessageId,
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// Its size, in bytes.
    pub size: u64,
    /// The bytes its details take in the row.
    pub details_len: usize,
    blob: BlobId,
}

/// The rows of some messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageRows {
    /// Those of the messages that are there: no more once their text reaches
    /// [`MAIL_SLICE_TEXT_BYTES`].
    pub rows: Vec<MessageRow>,
    /// How many of the messages asked for were looked at, one at least.
    pub looked_at: usize,
}

/// What a message says of itself, as its row has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageText {
    /// `Message-ID`, without its angle brackets.
    pub message_id: Option<String>,
    /// The rest.
    pub details: MessageDetails,
}

/// One row by its UID. The columns are those of the changes of a Mailbox, then
/// what a client is given of a message alone.
pub(crate) const ROW: &str = "SELECT uid, message_id, modseq, deleted, messages.received_at, size,
            (SELECT group_concat(keyword, ' ') FROM keywords
             WHERE keywords.message_id = memberships.message_id),
            blob_id, length(details)
     FROM memberships CROSS JOIN messages ON id = message_id
     WHERE mailbox_id = ?1 AND uid = ?2";

/// The bytes of a message, opened when they are first asked for. It holds one
/// chunk of them.
pub struct MessageBytes<'a> {
    on_pool: &'a OnPool,
    keyring: Arc<Keyring>,
    path: PathBuf,
    user: u32,
    id: BlobId,
    size: u64,
    reader: Option<BlobReader<std::fs::File>>,
}

impl<'a> MessageBytes<'a> {
    /// Those of the blob `id` of `size` bytes in the file at `path`, sealed under
    /// `keyring`.
    pub(crate) fn new(
        on_pool: &'a OnPool,
        keyring: Arc<Keyring>,
        path: PathBuf,
        user: u32,
        (id, size): (BlobId, u64),
    ) -> Self {
        Self {
            on_pool,
            keyring,
            path,
            user,
            id,
            size,
            reader: None,
        }
    }
}

impl MessageBytes<'_> {
    /// How many there are.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Those from `position` to the end of their chunk, once it
    /// authenticates: none at the end of the message or past it.
    pub fn at(&mut self, position: u64) -> Result<&[u8], StoreError> {
        if position >= self.size {
            return Ok(&[]);
        }
        let reader = match &mut self.reader {
            Some(reader) => reader,
            closed => closed.insert(Self::open(
                self.on_pool,
                &self.keyring,
                &self.path,
                self.user,
                self.id,
                self.size,
            )?),
        };
        reader.at(position).map_err(blob_error(&self.path))
    }

    fn open(
        on_pool: &OnPool,
        keyring: &Keyring,
        path: &std::path::Path,
        user: u32,
        id: BlobId,
        size: u64,
    ) -> Result<BlobReader<std::fs::File>, StoreError> {
        let opened = tree::open_private_file(on_pool, path, user, FileAccess::Read);
        let file = opened.map_err(|error| match error {
            // Told apart from another file that is not there.
            StoreError::Io { source, path, .. } if source.kind() == io::ErrorKind::NotFound => {
                StoreError::Blob {
                    path,
                    source: BlobError::Io(source),
                }
            }
            error => error,
        })?;
        BlobReader::new(keyring, id, size, file).map_err(blob_error(path))
    }
}

impl Store {
    /// The rows of the first messages of `uids` in a Mailbox, in that order, of
    /// one moment. One that is not there has none.
    pub async fn message_rows(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<u32>,
    ) -> Result<MessageRows, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let mut statement = snapshot.prepare(ROW)?;
            let mut rows = Vec::with_capacity(uids.len());
            let (mut looked_at, mut text) = (0, 0);
            for uid in uids {
                if text >= MAIL_SLICE_TEXT_BYTES {
                    break;
                }
                looked_at += 1;
                let row = statement.query_row((number(mailbox), uid), |row| {
                    let blob: String = row.get(7)?;
                    Ok(MessageRow {
                        flags: MessageFlags::read(row)?,
                        message: id_at(row, 1)?,
                        received_at_unix_ms: row.get(4)?,
                        size: row.get::<_, i64>(5)?.cast_unsigned(),
                        details_len: row.get::<_, u32>(8)? as usize,
                        blob: blob
                            .parse()
                            .map_err(|error| unreadable(7, Type::Text, error))?,
                    })
                });
                if let Some(row) = row.optional()? {
                    text += row.flags.text_len();
                    rows.push(row);
                }
            }
            Ok(MessageRows { rows, looked_at })
        })
        .await
    }

    /// What `look` makes of the bytes of the message `row` names, on the
    /// blocking pool. `place` is what counts its memory: it is waited for last,
    /// so that whoever has it waits for nothing else, and `look` is given it,
    /// since it goes on when its caller is dropped.
    pub async fn look_at_bytes<P: Send + 'static, T: Send + 'static>(
        &self,
        account: AccountId,
        row: &MessageRow,
        place: impl Future<Output = P>,
        look: impl FnOnce(&mut MessageBytes<'_>, P) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        self.look_at_blob(account, row.blob, row.size, place, look)
            .await
    }

    /// The same for the blob `id` of `size` bytes, as
    /// [`StoredMessage`](crate::StoredMessage) names them.
    pub async fn look_at_blob<P: Send + 'static, T: Send + 'static>(
        &self,
        account: AccountId,
        id: BlobId,
        size: u64,
        place: impl Future<Output = P>,
        look: impl FnOnce(&mut MessageBytes<'_>, P) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (keyring, _) = self.account_blob_keys(account).await?;
        let state = Arc::clone(self.state()?);
        let place = place.await;
        self.pool
            .run(move |on_pool| {
                let root = account_blob_root(&state.data_directory, account);
                let path = root.join(account_blob_relative(&id));
                let mut bytes = MessageBytes::new(on_pool, keyring, path, state.user, (id, size));
                look(&mut bytes, place)
            })
            .await
    }

    /// The same with what the message says of itself, which takes many times
    /// [`MessageRow::details_len`] once read. `None` when the message is gone
    /// since `row` was read.
    ///
    /// The connection is given back before `look` starts.
    pub async fn look_at_message<P: Send + 'static, T: Send + 'static>(
        &self,
        account: AccountId,
        row: &MessageRow,
        place: impl Future<Output = P>,
        look: impl FnOnce(MessageText, &mut MessageBytes<'_>, P) -> Result<T, StoreError>
        + Send
        + 'static,
    ) -> Result<Option<T>, StoreError> {
        let database = self.database(DatabaseName::Account(account)).await?;
        let permits = Arc::clone(&database.read_permits);
        let permit = permits.acquire_owned().await;
        let permit = permit.map_err(|_| StoreError::Closed)?;
        let clock = Arc::clone(&self.state()?.clock);
        let message = row.message;
        self.look_at_bytes(account, row, place, move |bytes, place| {
            let text = database.read(bytes.on_pool, |connection| {
                let sql = "SELECT header_message_id, details FROM messages WHERE id = ?1";
                let found = connection.query_row(sql, [number(message)], |row| {
                    let details = row.get_ref(1)?.as_blob()?;
                    Ok(MessageText {
                        message_id: row.get(0)?,
                        details: MessageDetails::from_stored(details)
                            .map_err(|error| unreadable(1, Type::Blob, error))?,
                    })
                });
                found.optional()
            });
            drop(permit);
            database.touch(clock.monotonic());
            text?.map(|text| look(text, bytes, place)).transpose()
        })
        .await
    }
}
