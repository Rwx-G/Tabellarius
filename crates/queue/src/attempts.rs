//! Where each try went: the journal (AD-17) of the addresses an attempt to
//! deliver connected to, or could not, and of the servers a policy of the domain
//! kept it from. A Delivery record says what became of a
//! message, and this how: a kill may lose a row, and no row decides anything.
//!
//! A row lives as long as the Delivery record it is of. It is in no op, so
//! [`AttemptSweep`] finds the rows whose record is gone, a page at a time.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, JournalRows, JournalTable, Store, StoreError, TableLifecycle,
    decode_payload,
};
use tabellarius_types::id::DeliveryId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, PersonalData, Retention,
};
use tabellarius_types::limits::{
    DANE_RECORD_TEXT_MAX_CHARS, DANE_RECORDS_RECORDED_MAX, MTA_STS_FAILURE_MAX_CHARS,
    OUTBOUND_ATTEMPTS_PER_PRUNE,
};
use tabellarius_types::text::one_line;

use crate::inbound::{QUEUE, QueueError};
use crate::message::{EnvelopeError, versioned};
use crate::ops::{QueueFamily, QueueOpError, stored};
use crate::outbound_message::{Answer, DamagedRow, coded};
use crate::sql;

const ATTEMPTS: &str = "outbound_attempts";

/// `try` is that of the event with the result, and `number` tells the rows of
/// one try apart, from 1. The first byte of `detail` says how to read the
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

const DETAIL_VERSION: u8 = 3;

coded! {
    /// Why a connection went on without TLS.
    Downgrade, "reason for plaintext":
    /// The server does not offer `STARTTLS`.
    NotOffered = 1,
    /// The server knows no `EHLO`, and thus no extension.
    NoExtensions = 2,
    /// No TLS was tried: [`AttemptDetail::way`] says why.
    Fallback = 3,
}

coded! {
    /// Why a connection was not made as TLS is offered first.
    FallbackCause, "cause of a fallback":
    /// A handshake with the server failed in the same attempt.
    Failure = 1,
    /// One did in an earlier attempt, and the server is remembered by what
    /// reached it then ([`TlsFallbacks`](crate::TlsFallbacks)).
    Memory = 2,
}

/// What a connection was made with. It may come to less where the server offers
/// no `STARTTLS`, which its [`Protection`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsWay {
    /// TLS with every group of the settings.
    Offered,
    /// TLS with classical groups alone.
    Classical(FallbackCause),
    /// No TLS.
    Plaintext(FallbackCause),
}

coded! {
    /// How much a policy of a domain is held to.
    PolicyMode, "mode of a policy":
    /// What fails it is recorded, and the mail goes all the same.
    Testing = 1,
    /// Mail that fails it waits.
    Enforce = 2,
}

/// The policy of the domain that held for a server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppliedPolicy {
    /// None: TLS is used where it is offered.
    None,
    /// An MTA-STS policy (RFC 8461).
    MtaSts {
        /// The domain that published it.
        domain: String,
        /// Its id.
        id: String,
        /// Its mode.
        mode: PolicyMode,
    },
    /// The TLSA records of the server (RFC 7672).
    Dane {
        /// Their base domain: the server, or the end of its aliases.
        base: String,
        /// The records as text, as many and as much of each as
        /// [`AppliedPolicy::dane`] keeps. None where they could not be told.
        records: Vec<String>,
    },
}

impl AppliedPolicy {
    /// That of the `records` at `base`: [`DANE_RECORDS_RECORDED_MAX`] of them at
    /// most, each cut to [`DANE_RECORD_TEXT_MAX_CHARS`].
    pub fn dane(base: &str, records: impl Iterator<Item = String>) -> Self {
        let kept = records.take(DANE_RECORDS_RECORDED_MAX);
        let cut = |record: String| record.chars().take(DANE_RECORD_TEXT_MAX_CHARS).collect();
        Self::Dane {
            base: base.to_owned(),
            records: kept.map(cut).collect(),
        }
    }
}

/// Does not show the domain.
impl fmt::Debug for AppliedPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("None"),
            Self::MtaSts { mode, .. } => formatter
                .debug_struct("MtaSts")
                .field("mode", mode)
                .finish_non_exhaustive(),
            Self::Dane { records, .. } => formatter
                .debug_struct("Dane")
                .field("records", &records.len())
                .finish_non_exhaustive(),
        }
    }
}

coded! {
    /// What was not as a policy asks, or why a policy was not had, as the
    /// reports of TLS-RPT sort it (RFC 8460, section 4.3).
    TlsFailureKind, "TLS failure":
    /// The server offers no `STARTTLS`, or takes none.
    StartTlsNotSupported = 1,
    /// The certificate is for another name.
    CertificateHostMismatch = 2,
    /// The time of the certificate is over.
    CertificateExpired = 3,
    /// No authority this server trusts vouches for the certificate.
    CertificateNotTrusted = 4,
    /// Any other failure: the policy does not name the server, or the handshake
    /// came to nothing.
    ValidationFailure = 5,
    /// The policy was not had from its host.
    StsPolicyFetch = 6,
    /// What its host has is no policy.
    StsPolicyInvalid = 7,
    /// The certificate of its host is refused.
    StsWebpkiInvalid = 8,
    /// A fault of this server, of which no report tells the domain.
    Local = 9,
    /// The server has TLSA records, of which none can be used.
    TlsaInvalid = 10,
    /// Whether the server has TLSA records cannot be told.
    DnssecInvalid = 11,
}

impl TlsFailureKind {
    /// Its name in a report; none for a fault of this server.
    pub const fn report_name(self) -> Option<&'static str> {
        Some(match self {
            Self::StartTlsNotSupported => "starttls-not-supported",
            Self::CertificateHostMismatch => "certificate-host-mismatch",
            Self::CertificateExpired => "certificate-expired",
            Self::CertificateNotTrusted => "certificate-not-trusted",
            Self::ValidationFailure => "validation-failure",
            Self::StsPolicyFetch => "sts-policy-fetch-error",
            Self::StsPolicyInvalid => "sts-policy-invalid",
            Self::StsWebpkiInvalid => "sts-webpki-invalid",
            Self::TlsaInvalid => "tlsa-invalid",
            Self::DnssecInvalid => "dnssec-invalid",
            Self::Local => return None,
        })
    }
}

/// A failure of TLS or of a policy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFailure {
    /// Its type.
    pub kind: TlsFailureKind,
    /// Why, on one line of [`MTA_STS_FAILURE_MAX_CHARS`] at most.
    pub reason: String,
}

impl TlsFailure {
    /// One of the type `kind`. A stranger may have written a part of `reason`,
    /// which is cut.
    pub fn new(kind: TlsFailureKind, reason: &str) -> Self {
        let reason = one_line(reason);
        Self {
            kind,
            reason: reason.chars().take(MTA_STS_FAILURE_MAX_CHARS).collect(),
        }
    }
}

/// Does not show the reason, which may name a server.
impl fmt::Debug for TlsFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsFailure")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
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
    /// The handshake failed, and this connection took nothing else.
    Failed {
        /// The versions this server offered.
        offered: Vec<String>,
    },
}

/// What is known of one address an attempt went to, or of a server a policy kept
/// it from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptDetail {
    /// The name of the server, as the MX record has it.
    pub mx: String,
    /// The address that was connected to. None for a server that was left
    /// without a connection.
    pub address: Option<IpAddr>,
    /// The address of this server the connection left from, where it was bound
    /// to one.
    pub source: Option<IpAddr>,
    /// What the connection was made with.
    pub way: TlsWay,
    /// How the connection was protected.
    pub protection: Protection,
    /// The policy that held.
    pub policy: AppliedPolicy,
    /// What was not as the policy asks, whether the mail went all the same or
    /// not, or why the handshake failed.
    pub failure: Option<TlsFailure>,
    /// Why the policy the domain has now was not had: `policy` is then an
    /// earlier one, or none.
    pub policy_failure: Option<TlsFailure>,
    /// What came of it for the recipient. `None` when the attempt ended, for a
    /// reason of this server, before that was known.
    pub answer: Option<Answer>,
}

/// Shows neither the server nor an address.
impl fmt::Debug for AttemptDetail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttemptDetail")
            .field("way", &self.way)
            .field("protection", &self.protection)
            .field("policy", &self.policy)
            .field("failure", &self.failure)
            .field("policy_failure", &self.policy_failure)
            .field("answer", &self.answer)
            .finish_non_exhaustive()
    }
}

impl AttemptDetail {
    fn to_row(&self) -> Result<Vec<u8>, CodecError> {
        versioned(DETAIL_VERSION, self)
    }

    pub(crate) fn from_row(row: &[u8]) -> Result<Self, EnvelopeError> {
        match row.split_first() {
            None => Err(EnvelopeError::Empty),
            Some((&1, value)) => Ok(decode_payload::<AttemptDetailV1>(value)?.into()),
            Some((&2, value)) => Ok(decode_payload::<AttemptDetailV2>(value)?.into()),
            Some((&DETAIL_VERSION, value)) => Ok(decode_payload(value)?),
            Some((&other, _)) => Err(EnvelopeError::UnknownVersion(other)),
        }
    }
}

/// The detail of version 1, from before any policy was applied. It never
/// changes.
#[derive(Deserialize)]
struct AttemptDetailV1 {
    mx: String,
    address: IpAddr,
    source: Option<IpAddr>,
    protection: Protection,
    /// The code of the one there was: none.
    _policy: u8,
    answer: Option<Answer>,
}

impl From<AttemptDetailV1> for AttemptDetail {
    fn from(old: AttemptDetailV1) -> Self {
        Self {
            mx: old.mx,
            address: Some(old.address),
            source: old.source,
            way: TlsWay::Offered,
            protection: old.protection,
            policy: AppliedPolicy::None,
            failure: None,
            policy_failure: None,
            answer: old.answer,
        }
    }
}

/// The detail of version 2, from before a handshake that failed was followed by
/// anything. It never changes.
#[derive(Deserialize)]
struct AttemptDetailV2 {
    mx: String,
    address: Option<IpAddr>,
    source: Option<IpAddr>,
    protection: Protection,
    policy: AppliedPolicy,
    failure: Option<TlsFailure>,
    policy_failure: Option<TlsFailure>,
    answer: Option<Answer>,
}

impl From<AttemptDetailV2> for AttemptDetail {
    fn from(old: AttemptDetailV2) -> Self {
        Self {
            mx: old.mx,
            address: old.address,
            source: old.source,
            way: TlsWay::Offered,
            protection: old.protection,
            policy: old.policy,
            failure: old.failure,
            policy_failure: old.policy_failure,
            answer: old.answer,
        }
    }
}

/// One address a try went to, or a server it was kept from.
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
            detail: AttemptDetail::from_row(&detail).map_err(DamagedRow::from)?,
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
