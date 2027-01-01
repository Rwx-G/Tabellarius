//! The failures a receiver reports by mail after it took a message.

use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_identity::Failure;
use tabellarius_mime::{DeliveryReport, ReportText, ReportedRecipient};
use tabellarius_store::{Batch, Prepare, Store, Tx};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{AllocatedId, DeliveryId};

use crate::claims::Outbound;
use crate::failure_classes::Judgment;
use crate::inbound::{QUEUE, QueueError};
use crate::ops::{QueueFamily, QueueOp, QueueOpError, stored};
use crate::outbound_message::{DamagedRow, DeliveryStatus, EnhancedCode, EventDetail, Source};
use crate::outbound_ops::add_event;
use crate::sql;

/// What is kept of such a report: nothing of the message it returns, and no
/// address. `Debug` shows nothing a stranger wrote.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BounceReport {
    /// The server that gave up, by the name it gives itself.
    pub reporting_host: Option<String>,
    /// The server that refused the message there, by the name that one gives
    /// it.
    pub remote_host: Option<String>,
    /// What the failure is about.
    pub status: Option<EnhancedCode>,
    /// The code the remote server answered with.
    pub code: Option<u16>,
    /// The enhanced code it answered with.
    pub enhanced: Option<EnhancedCode>,
    /// What it answered. None when [`BounceReport::is_another_address`]: servers
    /// repeat the address they refuse.
    pub text: Option<String>,
    /// Whether the address that failed is another one than the message was sent
    /// to, which sent it on.
    pub is_another_address: bool,
}

impl BounceReport {
    /// What `report` says of `found`, one of its recipients that failed, of a
    /// message that was sent to `written_to`.
    pub fn of(report: &DeliveryReport, found: &ReportedRecipient, written_to: &AddressKey) -> Self {
        let last = found.address.as_ref();
        let last = last.and_then(|address| AddressKey::of(address.as_str()));
        let is_another_address = last.as_ref() != Some(written_to);
        let host = |host: &Option<ReportText>| host.as_ref().map(|text| text.as_str().to_owned());
        let answer = found.diagnostic.as_ref();
        Self {
            reporting_host: host(&report.reporting_mta),
            remote_host: host(&found.remote_mta),
            status: found.status.map(EnhancedCode::from),
            code: answer.and_then(|answer| answer.code),
            enhanced: answer
                .and_then(|answer| answer.enhanced)
                .map(EnhancedCode::from),
            // It names the address, as a rule.
            text: answer
                .filter(|_| !is_another_address)
                .map(|answer| answer.text.as_str().to_owned()),
            is_another_address,
        }
    }
}

impl fmt::Debug for BounceReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BounceReport")
            .field("status", &self.status)
            .field("code", &self.code)
            .field("enhanced", &self.enhanced)
            .field("is_another_address", &self.is_another_address)
            .finish_non_exhaustive()
    }
}

/// Says that the receiver of a delivery gave it up after it had taken it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordBounce {
    pub(crate) delivery: DeliveryId,
    /// When the report came, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    pub(crate) report: BounceReport,
}

/// Why a bounce changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BounceRefused {
    /// The result of the attempt is not recorded yet: the report comes before
    /// it.
    #[error("the delivery waits for the result of an attempt")]
    Waits,
    /// It failed already.
    #[error("the delivery failed already")]
    FailedAlready,
    /// There is no such Delivery record, or not any more.
    #[error("there is no such Delivery record")]
    NoSuchRecord,
}

/// What a bounce needs to know of the delivery it is of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentDelivery {
    /// Who had the message sent.
    pub source: Source,
    /// The recipient, as the submitter wrote it.
    pub address: String,
    /// What it is found by.
    pub recipient: AddressKey,
    /// Where it stands.
    pub status: DeliveryStatus,
}

/// The columns of a [`SentDelivery`].
type SentRow = (u8, i64, String, u8);

/// What is known of the delivery `id`, if its record is still kept: one row by
/// its key, without its events.
pub async fn sent_delivery(
    store: &Store,
    id: DeliveryId,
) -> Result<Option<SentDelivery>, QueueError> {
    let found: Option<SentRow> = store
        .read(QUEUE, move |connection| {
            let mut statement = connection.prepare(sql::SENT_DELIVERY)?;
            let mut rows = statement.query([stored(id)])?;
            rows.next()?
                .map(|row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
                .transpose()
        })
        .await?;
    let Some((origin, submitter, address, status)) = found else {
        return Ok(None);
    };
    Ok(Some(SentDelivery {
        source: Source::from_columns(origin, submitter)?,
        recipient: AddressKey::of(&address).ok_or(DamagedRow::Domain)?,
        address,
        status: DeliveryStatus::try_from(status)?,
    }))
}

impl Outbound {
    /// Records that the delivery `id` bounced, as `report` says that came at
    /// `at_unix_ms` (UTC Unix milliseconds). Only one that was delivered bounces,
    /// and once: nothing is written for another ([`QueueError::BounceRefused`]).
    ///
    /// A recipient that is none by what the report says goes on the Suppression
    /// list in the same commit, as one that is refused at once does
    /// ([`Outbound::finish`]).
    pub async fn record_bounce(
        &self,
        store: &Store,
        id: DeliveryId,
        at_unix_ms: i64,
        report: BounceReport,
    ) -> Result<(), QueueError> {
        let judgment = Judgment::of_report(&report);
        let answer = report.text.clone();
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::Delivery, at_unix_ms);
        batch.push::<QueueFamily>(QueueOp::RecordBounce(Box::new(RecordBounce {
            delivery: id,
            at_unix_ms,
            report,
        })));
        if let Some(cause) = judgment.class.suppresses()
            && let Some((identities, period)) = self.suppressions(store)?
            && let Some(sent) = sent_delivery(store, id).await?
        {
            let Source::Identity(identity) = sent.source;
            let failures = [Failure {
                identity,
                recipient: &sent.address,
                cause,
                delivery: id,
                code: judgment.code,
                enhanced: judgment.enhanced.map(|code| code.to_string()),
                answer: answer.as_deref(),
            }];
            let submitted = identities.submit_failures(store, batch, &failures, period);
            submitted.await?;
        } else {
            store.submit(QUEUE, batch).await?;
        }
        Ok(())
    }
}

impl RecordBounce {
    pub(crate) fn check(&self, prepare: &Prepare<'_>) -> Result<(), QueueOpError> {
        let delivery = stored(self.delivery);
        let status: Option<u8> =
            prepare.query_optional(sql::SENT_DELIVERY, [delivery], |row| row.get(3))?;
        let status = status.ok_or(BounceRefused::NoSuchRecord)?;
        match DeliveryStatus::try_from(status)? {
            DeliveryStatus::Delivered => Ok(()),
            DeliveryStatus::Submitted
            | DeliveryStatus::Queued
            | DeliveryStatus::Deferred
            | DeliveryStatus::Unsubscribed => Err(BounceRefused::Waits.into()),
            DeliveryStatus::BouncedSync
            | DeliveryStatus::BouncedAsync
            | DeliveryStatus::Expired
            | DeliveryStatus::Dropped
            | DeliveryStatus::Suppressed => Err(BounceRefused::FailedAlready.into()),
        }
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), QueueOpError> {
        let detail = EventDetail {
            report: Some(Box::new(self.report.clone())),
            ..EventDetail::default()
        };
        let (delivery, kind) = (stored(self.delivery), DeliveryStatus::BouncedAsync);
        add_event(tx, delivery, kind, self.at_unix_ms, Some(&detail))
    }
}

pub(crate) fn golden_samples() -> Vec<QueueOp> {
    let code = |class| EnhancedCode {
        class,
        subject: 1,
        detail: 1,
    };
    vec![QueueOp::RecordBounce(Box::new(RecordBounce {
        delivery: DeliveryId::from_allocated(std::num::NonZeroU64::MIN),
        at_unix_ms: 1_796_515_200_000,
        report: BounceReport {
            reporting_host: Some("relay.example.net".to_owned()),
            remote_host: Some("mx.example.net".to_owned()),
            status: Some(code(5)),
            code: Some(550),
            enhanced: Some(code(5)),
            text: Some("550 5.1.1 no such user".to_owned()),
            is_another_address: false,
        },
    }))]
}
