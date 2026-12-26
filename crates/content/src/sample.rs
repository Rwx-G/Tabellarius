//! The one way to the messages of the sample of the Shadow mode: for somebody,
//! once the audit log has who it is.

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::Arc;

use tabellarius_audit::{Action, NotRecorded, Target, record};
use tabellarius_store::{Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::limits::{CONTENT_URL_LIFE, SHADOW_READS_PER_ENTRY};
use tokio::sync::Mutex;

use crate::urls::{ContentUrl, ContentUrls};

/// Who is shown messages of the sample.
#[derive(Clone, Debug)]
pub struct SampleReader {
    /// Who it is, for the audit log.
    pub actor: Actor,
    /// The number of the session: what one session was shown is not counted for
    /// the next one.
    pub session: u64,
}

/// Why nothing of the sample may be shown.
#[derive(Debug, thiserror::Error)]
pub enum NotShown {
    /// The audit log did not take the entry.
    #[error(transparent)]
    NotRecorded(#[from] NotRecorded),
    /// The key of the URL cannot be had.
    #[error("the URL of a message cannot be signed: {0}")]
    NotSigned(#[from] StoreError),
    /// It is the id of no message.
    #[error("there is no such message")]
    NoMessage,
}

/// What the session that reads was shown.
struct Shown {
    session: u64,
    messages: BTreeSet<i64>,
    /// How many more the last entry of the audit log covers.
    left: usize,
}

/// Records who is shown the messages of the sample, before they are: the mail is
/// that of people who did not ask for it.
///
/// One entry covers the next [`SHADOW_READS_PER_ENTRY`] messages of a session.
/// One that the session was shown before is not counted again.
pub struct SampleReads {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    urls: ContentUrls,
    shown: Mutex<Option<Shown>>,
}

impl SampleReads {
    /// Those of a server whose content host is `host`.
    pub fn new(store: Arc<Store>, clock: Arc<dyn Clock>, host: DomainName) -> Self {
        Self {
            urls: ContentUrls::new(Arc::clone(&store), Arc::clone(&clock), host),
            store,
            clock,
            shown: Mutex::new(None),
        }
    }

    /// Returns once the audit log has that `reader` is shown `messages`. None of
    /// them may be shown on an error.
    pub async fn record(&self, reader: &SampleReader, messages: &[i64]) -> Result<(), NotShown> {
        let mut shown = self.shown.lock().await;
        let shown = match &mut *shown {
            Some(shown) if shown.session == reader.session => shown,
            other => other.insert(Shown {
                session: reader.session,
                messages: BTreeSet::new(),
                left: 0,
            }),
        };
        for message in messages {
            if shown.messages.contains(message) {
                continue;
            }
            if shown.left == 0 {
                record(
                    &self.store,
                    reader.actor.clone(),
                    Origin::Administrator,
                    self.clock.now_unix_ms(),
                    Action::ShadowSampleRead {
                        messages: SHADOW_READS_PER_ENTRY,
                    },
                    Target::ShadowSample,
                )
                .await?;
                shown.left = SHADOW_READS_PER_ENTRY;
            }
            shown.left -= 1;
            shown.messages.insert(*message);
        }
        Ok(())
    }

    /// The body of `message` as a page for `reader`, which opens in a frame of
    /// the admin origin alone. It is not checked that there is such a message.
    pub async fn page(&self, reader: &SampleReader, message: i64) -> Result<ContentUrl, NotShown> {
        let id = u64::try_from(message).ok().and_then(NonZeroU64::new);
        let id = MessageId::from_allocated(id.ok_or(NotShown::NoMessage)?);
        self.record(reader, &[message]).await?;
        Ok(self.urls.page_of_sample(id, CONTENT_URL_LIFE)?)
    }
}
