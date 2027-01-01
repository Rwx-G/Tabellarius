//! Where each try went: the journal (AD-17) of the addresses an attempt to
//! deliver connected to, or could not. A Delivery record says what became of a
//! message, and this how: a kill may lose a row, and no row decides anything.
//!
//! A row lives as long as the Delivery record it is of. It is in no op, so
//! [`AttemptSweep`] finds the rows whose record is gone, a page at a time.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, JournalRows, JournalTable, Store, StoreError, TableLifecycle,
};
use tabellarius_types::id::DeliveryId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, PersonalData, Retention,
};
use tabellarius_types::limits::OUTBOUND_ATTEMPTS_PER_PRUNE;

use crate::inbound::{QUEUE, QueueError};
use crate::message::versioned;
use crate::ops::{QueueFamily, QueueOpError, stored};
use crate::outbound_message::{Answer, DamagedRow, coded, of_version};
use crate::sql;

const ATTEMPTS: &str = "outbound_attempts";

/// `try` is that of the event with the result, and `number` tells the addresses
/// of one try apart, from 1. The first byte of `detail` says how to read the
/// others.
pub(crate) const ATTEMPTS_TABLE: JournalTable = JournalTable {
    name: ATTEMPTS,
    database: DatabaseKind::Queue,
    schema: "CREATE TABLE outbound_attempts (
                 delivery INTEGER NOT NULL,
                 try INTEGER NOT NULL,
                 number INTEGER NOT NULL,
                 at INTEGER NOT NULL,
                 detail BLOB NOT NULL,
                 PRIMARY KEY (delivery, try, number)
             ) STRICT, WITHOUT ROWID;",
};

pub(crate) const ATTEMPTS_LIFECYCLE: TableLifecycle = TableLifecycle {
    table: ATTEMPTS,
    database: DatabaseKind::Queue,
    class: LifecycleClass::Journal,
    lifecycle: Lifecycle {
        personal_data: PersonalData::Metadata,
        retention: Retention::UntilEvent(LifecycleEvent::OutboundMessageClosed),
        deletion: &[DeletionHook::RetentionPrune],
    },
    residue: None,
};

const DETAIL_VERSION: u8 = 1;

coded! {
    /// Why a connection went on without TLS.
    Downgrade, "reason for plaintext":
    /// The server does not offer `STARTTLS`.
    NotOffered = 1,
    /// The server knows no `EHLO`, and thus no extension.
    NoExtensions = 2,
}

coded! {
    /// The policy of the domain that held for a connection.
    AppliedPolicy, "policy":
    /// None: TLS is used where it is offered.
    None = 1,
}

/// How a connection was protected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protection {
    /// It ended before that was settled.
    Undecided,
    /// By nothing.
    Plaintext(Downgrade),
    /// By TLS.
    Tls {
        /// The version, such as `TLSv1.3`.
        version: String,
        /// The group of the key exchange.
        group: Option<String>,
    },
    /// The handshake failed, and nothing was sent in its place.
    Failed {
        /// The versions this server offered.
        offered: Vec<String>,
    },
}

/// What is known of one address an attempt went to.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptDetail {
    /// The name of the server, as the MX record has it.
    pub mx: String,
    /// The address that was connected to.
    pub address: IpAddr,
    /// The address of this server the connection left from, where it was bound
    /// to one.
    pub source: Option<IpAddr>,
    /// How the connection was protected.
    pub protection: Protection,
    /// The policy that held.
    pub policy: AppliedPolicy,
    /// What came of it for the recipient. `None` when the attempt ended, for a
    /// reason of this server, before that was known.
    pub answer: Option<Answer>,
}

/// Shows neither the server nor an address.
impl fmt::Debug for AttemptDetail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttemptDetail")
            .field("protection", &self.protection)
            .field("policy", &self.policy)
            .field("answer", &self.answer)
            .finish_non_exhaustive()
    }
}

impl AttemptDetail {
    fn to_row(&self) -> Result<Vec<u8>, CodecError> {
        versioned(DETAIL_VERSION, self)
    }
}

/// One address a try went to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// The Delivery record.
    pub delivery: DeliveryId,
    /// Which try of it, from 1.
    pub tried: u32,
    /// When it ended, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// What is known of it.
    pub detail: AttemptDetail,
}

/// Puts `attempts` in the journal, those of one try in the order they have
/// here, once their results are committed. They are made as they are written.
pub async fn record_attempts(
    store: &Store,
    attempts: impl IntoIterator<Item = Attempt> + Send + 'static,
) -> Result<(), StoreError> {
    let rows = JournalRows::new::<QueueFamily>(ATTEMPTS, move |tx| {
        for mut attempt in attempts {
            attempt.detail.answer = attempt.detail.answer.map(Answer::cut);
            let (delivery, at) = (stored(attempt.delivery), attempt.at_unix_ms);
            let detail = attempt.detail.to_row()?;
            tx.execute(sql::ADD_ATTEMPT, (delivery, attempt.tried, at, detail))?;
        }
        Ok::<_, QueueOpError>(())
    });
    store.journal(QUEUE, rows).await
}

/// The addresses every try for the Delivery record `id` went to, in order.
pub async fn attempts(store: &Store, id: DeliveryId) -> Result<Vec<Attempt>, QueueError> {
    let rows: Vec<(u32, i64, Vec<u8>)> = store
        .read(QUEUE, move |connection| {
            connection
                .prepare(sql::ATTEMPTS_OF)?
                .query_map([stored(id)], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect()
        })
        .await?;
    let attempts = rows.into_iter().map(|(tried, at_unix_ms, detail)| {
        Ok(Attempt {
            delivery: id,
            tried,
            at_unix_ms,
            detail: of_version(&detail, DETAIL_VERSION).map_err(DamagedRow::from)?,
        })
    });
    Ok(attempts.collect::<Result<_, DamagedRow>>()?)
}

/// Goes through the rows of the attempts, again and again, and deletes those
/// whose Delivery record is gone. It has one place to go on from, so one for
/// the server.
#[derive(Debug, Default)]
pub struct AttemptSweep {
    after: i64,
}

impl AttemptSweep {
    /// Looks at the rows of the next [`OUTBOUND_ATTEMPTS_PER_PRUNE`] Delivery
    /// records, or begins again after the last one.
    pub async fn go_on(&mut self, store: &Store) -> Result<(), StoreError> {
        let after = self.after;
        let page: Vec<(i64, bool)> = store
            .read(QUEUE, move |connection| {
                connection
                    .prepare(sql::ATTEMPTED_AFTER)?
                    .query_map((after, OUTBOUND_ATTEMPTS_PER_PRUNE), |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })?
                    .collect()
            })
            .await?;
        let is_last = page.len() < OUTBOUND_ATTEMPTS_PER_PRUNE as usize;
        let last = page.last().map(|(delivery, _)| *delivery);
        let gone: Vec<i64> = page
            .into_iter()
            .filter_map(|(delivery, is_kept)| (!is_kept).then_some(delivery))
            .collect();
        if !gone.is_empty() {
            let rows = JournalRows::new::<QueueFamily>(ATTEMPTS, move |tx| {
                for delivery in gone {
                    tx.execute(sql::PRUNE_ATTEMPTS, [delivery])?;
                }
                Ok::<_, QueueOpError>(())
            });
            store.journal(QUEUE, rows).await?;
        }
        self.after = last.filter(|_| !is_last).unwrap_or(0);
        Ok(())
    }
}
