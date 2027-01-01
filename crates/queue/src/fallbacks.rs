//! The mail servers that could not be reached by TLS as it is offered, and what
//! reached them instead: a journal (AD-17) with a row for each, by its name in
//! the MX answer. It spares the next messages the connections that fail, for
//! [`TLS_FALLBACK_RETENTION`]; without it each tries the whole order again, so a
//! row that is lost or cannot be read costs time and nothing else.
//!
//! What was written is read back at once, though its group commit comes up to
//! [`JOURNAL_COMMIT_INTERVAL`](tabellarius_store::JOURNAL_COMMIT_INTERVAL)
//! later: until the database is seen to agree, the change is held in memory too,
//! and one whose commit failed is written again.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    DatabaseKind, JournalRows, JournalTable, Store, StoreError, TableLifecycle,
};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, PersonalData, Retention,
};
use tabellarius_types::limits::{TLS_FALLBACK_RETENTION, TLS_FALLBACKS_UNWRITTEN_MAX};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::inbound::{QUEUE, QueueError};
use crate::ops::{QueueFamily, QueueOpError};
use crate::outbound_message::coded;
use crate::sql;

const FALLBACKS: &str = "tls_fallbacks";

pub(crate) const FALLBACKS_TABLE: JournalTable = JournalTable {
    name: FALLBACKS,
    database: DatabaseKind::Queue,
    schema: "CREATE TABLE tls_fallbacks (
                 host TEXT NOT NULL PRIMARY KEY,
                 way INTEGER NOT NULL,
                 since INTEGER NOT NULL
             ) STRICT;
             CREATE INDEX tls_fallbacks_by_time ON tls_fallbacks (since);",
};

/// A server is one that somebody here wrote to, which is personal data.
pub(crate) const FALLBACKS_LIFECYCLE: TableLifecycle = TableLifecycle {
    table: FALLBACKS,
    database: DatabaseKind::Queue,
    class: LifecycleClass::Journal,
    lifecycle: Lifecycle {
        personal_data: PersonalData::Metadata,
        retention: Retention::Fixed(TLS_FALLBACK_RETENTION),
        deletion: &[DeletionHook::RetentionPrune],
    },
    residue: None,
};

coded! {
    /// What reached a mail server that TLS as it is offered did not.
    TlsFallback, "way to a mail server":
    /// TLS with classical groups alone.
    Classical = 1,
    /// No TLS: the server knows no version this one offers.
    Plaintext = 2,
}

/// What a server is remembered by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Known {
    way: TlsFallback,
    /// When the handshake failed, UTC Unix milliseconds.
    since_unix_ms: i64,
}

impl Known {
    /// Whether it counts. One from a time that did not come yet does not: the
    /// clock was wrong then or is now.
    fn counts_at(self, now_unix_ms: i64) -> bool {
        let age = now_unix_ms.saturating_sub(self.since_unix_ms);
        (0..milliseconds(TLS_FALLBACK_RETENTION)).contains(&age)
    }
}

/// Why a change may be gone after the next start, or is not made at all.
#[derive(Debug, thiserror::Error)]
pub enum FallbackNotKept {
    /// Too many others wait to be written. The change is not made.
    #[error("the changes that wait to be written leave it no room")]
    NoRoom,
    /// The store failed or refused.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A change that the database is not known to have.
#[derive(Clone)]
struct Unwritten {
    /// None for a server that is forgotten.
    known: Option<Known>,
    /// Its place among [`TLS_FALLBACKS_UNWRITTEN_MAX`], which the journal holds
    /// too.
    place: Arc<OwnedSemaphorePermit>,
}

/// What is remembered of the mail servers of others. One for the server: it
/// knows what was written a moment ago.
pub struct TlsFallbacks {
    unwritten: Mutex<BTreeMap<DomainName, Unwritten>>,
    places: Arc<Semaphore>,
}

impl Default for TlsFallbacks {
    fn default() -> Self {
        Self {
            unwritten: Mutex::default(),
            places: Arc::new(Semaphore::new(TLS_FALLBACKS_UNWRITTEN_MAX)),
        }
    }
}

impl TlsFallbacks {
    fn unwritten(&self) -> MutexGuard<'_, BTreeMap<DomainName, Unwritten>> {
        self.unwritten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// What `host` is remembered by at `now_unix_ms`.
    pub async fn read(
        &self,
        store: &Store,
        host: &DomainName,
        now_unix_ms: i64,
    ) -> Result<Option<TlsFallback>, QueueError> {
        let unwritten = self.unwritten().get(host).map(|held| held.known);
        let known = match unwritten {
            Some(known) => known,
            None => read_row(store, host).await?,
        };
        let known = known.filter(|known| known.counts_at(now_unix_ms));
        Ok(known.map(|known| known.way))
    }

    /// Remembers that `way` reached `host` after a handshake that failed at
    /// `since_unix_ms`, in the place of what was known.
    pub async fn remember(
        &self,
        store: &Store,
        host: &DomainName,
        way: TlsFallback,
        since_unix_ms: i64,
    ) -> Result<(), FallbackNotKept> {
        let known = Known { way, since_unix_ms };
        self.change(store, host, Some(known)).await
    }

    /// Forgets what `host` is remembered by.
    pub async fn forget(&self, store: &Store, host: &DomainName) -> Result<(), FallbackNotKept> {
        self.change(store, host, None).await
    }

    async fn change(
        &self,
        store: &Store,
        host: &DomainName,
        known: Option<Known>,
    ) -> Result<(), FallbackNotKept> {
        let take = || Arc::clone(&self.places).try_acquire_owned().ok();
        let place = match take() {
            Some(place) => Some(place),
            None => {
                store.commit_due_journals().await?;
                self.let_go_of_written(store).await?;
                take()
            }
        };
        let unwritten = Unwritten {
            known,
            place: Arc::new(place.ok_or(FallbackNotKept::NoRoom)?),
        };
        self.unwritten().insert(host.clone(), unwritten.clone());
        Ok(put_in_journal(store, host.clone(), unwritten).await?)
    }

    /// Lets go of the changes the database has.
    async fn let_go_of_written(&self, store: &Store) -> Result<(), StoreError> {
        let held = self.unwritten().clone();
        for (host, held) in held {
            // One that is damaged is not what was written.
            let is_written = match read_row(store, &host).await {
                Ok(known) => known == held.known,
                Err(QueueError::Store(error)) => return Err(error),
                Err(_) => false,
            };
            let mut unwritten = self.unwritten();
            let is_latest = unwritten
                .get(&host)
                .is_some_and(|now| Arc::ptr_eq(&now.place, &held.place));
            if is_written && is_latest {
                unwritten.remove(&host);
            }
        }
        Ok(())
    }

    /// Deletes what does not count any more at `now_unix_ms`, and writes again
    /// what the database does not have yet.
    pub async fn prune(&self, store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
        self.let_go_of_written(store).await?;
        let left = self.unwritten().clone();
        for (host, unwritten) in left {
            put_in_journal(store, host, unwritten).await?;
        }
        let lasts = milliseconds(TLS_FALLBACK_RETENTION);
        // The clock was far ahead when a later one was written.
        let bounds = (
            now_unix_ms.saturating_sub(lasts),
            now_unix_ms.saturating_add(lasts),
        );
        let is_due = store.read(QUEUE, move |connection| {
            connection.query_row(sql::FALLBACKS_TO_PRUNE, bounds, |row| row.get(0))
        });
        if !is_due.await? {
            return Ok(());
        }
        let rows = JournalRows::new::<QueueFamily>(FALLBACKS, move |tx| {
            tx.execute(sql::PRUNE_OLD_FALLBACKS, [bounds.0])?;
            tx.execute(sql::PRUNE_LATE_FALLBACKS, [bounds.1])?;
            Ok::<_, QueueOpError>(())
        });
        store.journal(QUEUE, rows).await
    }
}

async fn put_in_journal(
    store: &Store,
    host: DomainName,
    unwritten: Unwritten,
) -> Result<(), StoreError> {
    let rows = JournalRows::new::<QueueFamily>(FALLBACKS, move |tx| {
        match unwritten.known {
            Some(known) => tx.execute(
                sql::KEEP_FALLBACK,
                (host.as_str(), u8::from(known.way), known.since_unix_ms),
            )?,
            None => tx.execute(sql::FORGET_FALLBACK, [host.as_str()])?,
        };
        Ok::<_, QueueOpError>(())
    });
    store.journal(QUEUE, rows).await
}

async fn read_row(store: &Store, host: &DomainName) -> Result<Option<Known>, QueueError> {
    let host = host.as_str().to_owned();
    let row: Option<(u8, i64)> = store
        .read(QUEUE, move |connection| {
            let mut statement = connection.prepare(sql::KEPT_FALLBACK)?;
            let mut rows = statement.query([host])?;
            let row = rows.next()?;
            row.map(|row| Ok((row.get(0)?, row.get(1)?))).transpose()
        })
        .await?;
    let Some((way, since_unix_ms)) = row else {
        return Ok(None);
    };
    let way = TlsFallback::try_from(way)?;
    Ok(Some(Known { way, since_unix_ms }))
}
