//! The policies other domains published for the mail to them (MTA-STS), kept as
//! a journal (AD-17) until they expire. What one says is for `fetch` to read:
//! here it is a text with the domain it is of.
//!
//! What was written is read back at once, though its group commit comes up to
//! [`JOURNAL_COMMIT_INTERVAL`] later: until a row is seen in the database the
//! policy is held in memory too, and one whose commit failed is written again.
//! A kill loses the policies of the last moment, which are then fetched as on a
//! first contact.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tabellarius_store::{
    DatabaseKind, JOURNAL_COMMIT_INTERVAL, JournalRows, JournalTable, Store, StoreError,
    TableLifecycle,
};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, PersonalData, Retention,
};
use tabellarius_types::limits::{
    MTA_STS_MAX_AGE_MAX, MTA_STS_POLICIES_PER_PRUNE, MTA_STS_UNWRITTEN_BYTES,
    MTA_STS_UNWRITTEN_ENTRY_BYTES, MTA_STS_UNWRITTEN_PATIENCE,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout};

use crate::inbound::QUEUE;
use crate::ops::{QueueFamily, QueueOpError};
use crate::sql;

const POLICIES: &str = "mta_sts_policies";

pub(crate) const POLICIES_TABLE: JournalTable = JournalTable {
    name: POLICIES,
    database: DatabaseKind::Queue,
    schema: "CREATE TABLE mta_sts_policies (
                 domain TEXT NOT NULL PRIMARY KEY,
                 id TEXT NOT NULL,
                 policy TEXT NOT NULL,
                 fetched_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             ) STRICT;
             CREATE INDEX mta_sts_policies_by_expiry ON mta_sts_policies (expires_at);",
};

/// The domain is one that somebody here wrote to, which is personal data.
pub(crate) const POLICIES_LIFECYCLE: TableLifecycle = TableLifecycle {
    table: POLICIES,
    database: DatabaseKind::Queue,
    class: LifecycleClass::Journal,
    lifecycle: Lifecycle {
        personal_data: PersonalData::Metadata,
        retention: Retention::UntilUsedOrExpired,
        deletion: &[DeletionHook::RetentionPrune],
    },
    residue: None,
};

/// The policy of a domain, as it is kept.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredPolicy {
    /// The id its record had.
    pub id: String,
    /// The document.
    pub text: Arc<str>,
    /// When it was fetched, UTC Unix milliseconds.
    pub fetched_at_unix_ms: i64,
    /// When it goes, UTC Unix milliseconds.
    pub expires_at_unix_ms: i64,
}

/// Does not show the hosts of the domain.
impl fmt::Debug for StoredPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredPolicy")
            .field("fetched_at_unix_ms", &self.fetched_at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

impl StoredPolicy {
    /// Counts the time of one fetched while the clock was far ahead from
    /// `now_unix_ms`: no other would last for longer than `latest`.
    fn shorten(&mut self, now_unix_ms: i64, latest: i64) {
        if self.expires_at_unix_ms > latest {
            let lifetime = self
                .expires_at_unix_ms
                .saturating_sub(self.fetched_at_unix_ms);
            self.expires_at_unix_ms = now_unix_ms.saturating_add(lifetime);
            self.fetched_at_unix_ms = now_unix_ms;
        }
    }
}

/// Why a policy may be gone after the next start.
#[derive(Debug, thiserror::Error)]
pub enum PolicyNotKept {
    /// Too many others wait to be written.
    #[error("the policies that wait to be written leave it no room")]
    NoRoom,
    /// The store failed or refused.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A policy that is not known to be in the database.
#[derive(Clone)]
struct Unwritten {
    policy: StoredPolicy,
    /// Its part of [`MTA_STS_UNWRITTEN_BYTES`], which the journal holds too.
    room: Arc<OwnedSemaphorePermit>,
}

impl Unwritten {
    fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.room, &other.room)
    }
}

/// The policies of other domains. One for the server: it knows what was written
/// a moment ago.
pub struct MtaStsPolicies {
    unwritten: Mutex<BTreeMap<DomainName, Unwritten>>,
    room: Arc<Semaphore>,
}

impl Default for MtaStsPolicies {
    fn default() -> Self {
        Self {
            unwritten: Mutex::default(),
            room: Arc::new(Semaphore::new(MTA_STS_UNWRITTEN_BYTES)),
        }
    }
}

impl MtaStsPolicies {
    fn unwritten(&self) -> MutexGuard<'_, BTreeMap<DomainName, Unwritten>> {
        self.unwritten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The policy kept for `domain`, expired or not.
    pub async fn read(
        &self,
        store: &Store,
        domain: &DomainName,
    ) -> Result<Option<StoredPolicy>, StoreError> {
        let unwritten = self.unwritten().get(domain).cloned();
        match unwritten {
            Some(unwritten) => Ok(Some(unwritten.policy)),
            None => read_row(store, domain).await,
        }
    }

    /// The number of the row kept for `domain`, which names it in the log.
    pub async fn row_of(
        &self,
        store: &Store,
        domain: &DomainName,
    ) -> Result<Option<i64>, StoreError> {
        let domain = domain.as_str().to_owned();
        store
            .read(QUEUE, move |connection| {
                let mut statement = connection.prepare(sql::POLICY_ROW)?;
                let mut rows = statement.query([domain])?;
                rows.next()?.map(|row| row.get(0)).transpose()
            })
            .await
    }

    /// Keeps `policy` for `domain`, in the place of the one before. After an
    /// error of the store it is still read back until the server stops, and
    /// [`MtaStsPolicies::prune`] tries again.
    pub async fn write(
        &self,
        store: &Store,
        domain: &DomainName,
        policy: StoredPolicy,
    ) -> Result<(), PolicyNotKept> {
        let bytes = domain.as_str().len() + policy.id.len() + policy.text.len();
        let room = self.take_room(store, bytes + MTA_STS_UNWRITTEN_ENTRY_BYTES);
        let unwritten = Unwritten {
            policy,
            room: Arc::new(room.await.ok_or(PolicyNotKept::NoRoom)?),
        };
        self.unwritten().insert(domain.clone(), unwritten.clone());
        Ok(put_in_journal(store, domain.clone(), unwritten).await?)
    }

    /// Takes `bytes` for a policy. While there is no room, has the journal
    /// written and lets go of what is there, for
    /// [`MTA_STS_UNWRITTEN_PATIENCE`] at most.
    async fn take_room(&self, store: &Store, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let bytes = u32::try_from(bytes).ok()?;
        let take = || Arc::clone(&self.room).try_acquire_many_owned(bytes).ok();
        if let Some(room) = take() {
            return Some(room);
        }
        let taken = timeout(MTA_STS_UNWRITTEN_PATIENCE, async {
            loop {
                if let Err(error) = store.commit_due_journals().await {
                    tracing::error!(%error, "the journals are not committed");
                }
                if let Err(error) = self.forget_written(store).await {
                    tracing::error!(%error, "cannot read the policies of other domains");
                }
                match take() {
                    Some(room) => return room,
                    None => sleep(JOURNAL_COMMIT_INTERVAL).await,
                }
            }
        });
        taken.await.ok()
    }

    /// Lets go of the policies the database has.
    async fn forget_written(&self, store: &Store) -> Result<(), StoreError> {
        let held = self.unwritten().clone();
        for (domain, held) in held {
            if read_row(store, &domain).await?.as_ref() != Some(&held.policy) {
                continue;
            }
            let mut unwritten = self.unwritten();
            // Another one may be there by now.
            if unwritten.get(&domain).is_some_and(|now| now.is(&held)) {
                unwritten.remove(&domain);
            }
        }
        Ok(())
    }

    /// Deletes the policies that expired by `now_unix_ms`, a part of them at a
    /// time, and writes again what is not in the database yet.
    pub async fn prune(&self, store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
        let latest = now_unix_ms.saturating_add(milliseconds(MTA_STS_MAX_AGE_MAX));
        self.forget_written(store).await?;
        let left = {
            let mut unwritten = self.unwritten();
            unwritten.retain(|_, held| held.policy.expires_at_unix_ms > now_unix_ms);
            for held in unwritten.values_mut() {
                held.policy.shorten(now_unix_ms, latest);
            }
            unwritten.clone()
        };
        for (domain, unwritten) in left {
            put_in_journal(store, domain, unwritten).await?;
        }
        let is_due = store.read(QUEUE, move |connection| {
            connection.query_row(sql::POLICIES_TO_PRUNE, (now_unix_ms, latest), |row| {
                row.get(0)
            })
        });
        if !is_due.await? {
            return Ok(());
        }
        let rows = JournalRows::new::<QueueFamily>(POLICIES, move |tx| {
            tx.execute(
                sql::PRUNE_POLICIES,
                (now_unix_ms, MTA_STS_POLICIES_PER_PRUNE),
            )?;
            tx.execute(sql::SHORTEN_POLICIES, (now_unix_ms, latest))?;
            Ok::<_, QueueOpError>(())
        });
        store.journal(QUEUE, rows).await
    }
}

async fn put_in_journal(
    store: &Store,
    domain: DomainName,
    unwritten: Unwritten,
) -> Result<(), StoreError> {
    let rows = JournalRows::new::<QueueFamily>(POLICIES, move |tx| {
        let StoredPolicy {
            id,
            text,
            fetched_at_unix_ms,
            expires_at_unix_ms,
        } = &unwritten.policy;
        let times = (fetched_at_unix_ms, expires_at_unix_ms);
        tx.execute(
            sql::KEEP_POLICY,
            (domain.as_str(), id, &**text, times.0, times.1),
        )?;
        Ok::<_, QueueOpError>(())
    });
    store.journal(QUEUE, rows).await
}

async fn read_row(store: &Store, domain: &DomainName) -> Result<Option<StoredPolicy>, StoreError> {
    let domain = domain.as_str().to_owned();
    store
        .read(QUEUE, move |connection| {
            let mut statement = connection.prepare(sql::KEPT_POLICY)?;
            let mut rows = statement.query([domain])?;
            let Some(row) = rows.next()? else {
                return Ok(None);
            };
            Ok(Some(StoredPolicy {
                id: row.get(0)?,
                text: row.get::<_, String>(1)?.into(),
                fetched_at_unix_ms: row.get(2)?,
                expires_at_unix_ms: row.get(3)?,
            }))
        })
        .await
}
