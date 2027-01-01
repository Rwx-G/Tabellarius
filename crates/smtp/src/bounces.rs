//! What becomes of the mail to the return paths this server makes (FR-49): the
//! failures other servers report once they had a message.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tabellarius_delivery::Delivery;
use tabellarius_identity::{BounceKeys, BounceTokenCheck, Identities};
use tabellarius_mime::{
    EnhancedCode as ReportedCode, ReportSource, ReportText, ReportedRecipient, delivery_report,
};
use tabellarius_queue::{
    BounceRefused, BounceReport, EnhancedCode, QueueError, Source, record_bounce, sent_delivery,
};
use tabellarius_spam::learning::Reading;
use tabellarius_store::{Spooled, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{DELIVERY_REPORT_SOURCE_MAX_BYTES, SMTP_DELIVERY_TIMEOUT};
use tokio::time::timeout;

use crate::server::events;

/// What a session asks of who takes the bounces. The recipient comes first,
/// then its message.
pub trait TakeBounces: Send + Sync {
    /// The delivery `token` was made for, if this server made it. It reads
    /// nothing, and does not block: anybody may write such a token.
    fn check(&self, token: &BounceToken) -> Result<DeliveryId, BounceRefusal>;

    /// What is known of `delivery`, if its bounces are still taken.
    fn find(
        &self,
        delivery: DeliveryId,
    ) -> Pin<Box<dyn Future<Output = Result<Bounced, BounceRefusal>> + Send + '_>>;

    /// Told of a message to the return path of `bounced` that was refused before
    /// it was there whole, so that [`TakeBounces::take`] never has it.
    fn not_received(&self, bounced: &Bounced);

    /// Takes a message to the return path of a delivery. What it says is
    /// committed by then, or nothing of it counts: its sender learns no more, and
    /// nobody answers it. What [`Deliver::deliver`](crate::Deliver::deliver) says
    /// of the time and of a session that is dropped holds here too.
    fn take(&self, mail: BounceMail) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>>;
}

/// Why a recipient with the structure of a token is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceRefusal {
    /// It is refused as any address there is not.
    Unknown,
    /// Nobody can tell now.
    NotNow,
}

/// A delivery whose bounces are taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bounced {
    /// Its Delivery record.
    pub delivery: DeliveryId,
    /// Whom it was to.
    pub recipient: AddressKey,
}

/// A message to the return path of a delivery.
pub struct BounceMail {
    /// Names the message in the reply and in the logs.
    pub id: String,
    /// Whose return path it is.
    pub bounced: Bounced,
    /// Whether it has a sender: a report of a server has none.
    pub has_sender: bool,
    /// When its end was read, UTC Unix milliseconds.
    pub received_at_unix_ms: i64,
    /// Its first [`DELIVERY_REPORT_SOURCE_MAX_BYTES`].
    pub text: Spooled,
}

/// Shows nothing of what the peer said.
impl fmt::Debug for BounceMail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BounceMail")
            .field("delivery", &self.bounced.delivery)
            .field("size", &self.text.size())
            .finish_non_exhaustive()
    }
}

/// What became of such a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceTaken {
    /// Nobody has to send it again, whatever it was.
    Taken,
    /// It has to come again.
    NotNow,
}

events! {
    /// What a recipient or a message with a bounce token came to, to be counted:
    /// one for each that is refused or taken. None says of whom.
    BounceOutcome:
    /// The recipient has a delivery, and the message reports that it failed.
    Attributed,
    /// The recipient was refused: no key of this server signed it so.
    Forged,
    /// The recipient was refused: its key went, or never was.
    UnknownKey,
    /// The recipient was refused, or the message counted for nothing: the
    /// Delivery record is not kept any more.
    UnknownRecord,
    /// The recipient was refused: the Sending identity is deleted.
    IdentityDeleted,
    /// The message is no report this server can read.
    NoReport,
    /// The report says that the message is late, or went on.
    NoFailure,
    /// The report is of another recipient.
    AnotherRecipient,
    /// The delivery had failed already.
    FailedAlready,
    /// The message has to come again: the result of the attempt is not there yet.
    Early,
    /// The recipient or the message has to come again, for a fault of the store.
    StoreFailed,
    /// The message was refused before it was there whole, for its size or its
    /// form, or because there was no room for it.
    NotReceived,
}

impl BounceOutcome {
    /// Its name in the logs and the metrics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Attributed => "attributed",
            Self::Forged => "forged",
            Self::UnknownKey => "unknown_key",
            Self::UnknownRecord => "unknown_record",
            Self::IdentityDeleted => "identity_deleted",
            Self::NoReport => "no_report",
            Self::NoFailure => "no_failure",
            Self::AnotherRecipient => "another_recipient",
            Self::FailedAlready => "failed_already",
            Self::Early => "early",
            Self::StoreFailed => "store_failed",
            Self::NotReceived => "not_received",
        }
    }
}

/// Attributes each bounce to the delivery its token was made for.
pub struct Bounces {
    /// Where the Delivery records are.
    pub store: Arc<Store>,
    /// The keys of the tokens.
    pub keys: Arc<BounceKeys>,
    /// The Sending identities there are.
    pub identities: Arc<Identities>,
    /// Whose turns and memory a report is read with.
    pub delivery: Arc<Delivery>,
    /// Tells for how long a token is taken.
    pub clock: Arc<dyn Clock>,
    /// Told of each outcome.
    pub happened: Box<dyn Fn(BounceOutcome) + Send + Sync>,
}

impl Bounces {
    fn refuse(&self, outcome: BounceOutcome) -> BounceRefusal {
        (self.happened)(outcome);
        match outcome {
            BounceOutcome::StoreFailed => BounceRefusal::NotNow,
            _ => BounceRefusal::Unknown,
        }
    }

    async fn known(&self, delivery: DeliveryId) -> Result<Bounced, BounceOutcome> {
        let sent = sent_delivery(&self.store, delivery).await;
        let sent = sent.map_err(|error| {
            tracing::error!(%delivery, %error, "cannot look a delivery up for its bounce");
            BounceOutcome::StoreFailed
        })?;
        let sent = sent.ok_or(BounceOutcome::UnknownRecord)?;
        let Source::Identity(identity) = sent.source;
        if self.identities.snapshot().get(identity).is_none() {
            return Err(BounceOutcome::IdentityDeleted);
        }
        Ok(Bounced {
            delivery,
            recipient: sent.recipient,
        })
    }

    async fn attribute(&self, mail: &BounceMail) -> Result<(), BounceOutcome> {
        let delivery = mail.bounced.delivery;
        let failed = |error: &dyn fmt::Display| {
            tracing::error!(%delivery, %error, "a bounce cannot be attributed now");
            BounceOutcome::StoreFailed
        };
        let size = mail.text.size().min(DELIVERY_REPORT_SOURCE_MAX_BYTES);
        let turn = Reading::turn(&*self.delivery, size).await;
        let turn = turn.ok_or_else(|| failed(&StoreError::Closed))?;
        let read = mail.text.reader().piece(size, turn).await;
        let (_, bytes, turn) = read.map_err(|error| failed(&error))?;
        let (recipient, has_sender) = (mail.bounced.recipient.clone(), mail.has_sender);
        let reading = self.store.run_blocking(move || {
            let _held = turn;
            reported(&bytes, &recipient, has_sender)
        });
        let report = reading.await.map_err(|error| failed(&error))??;
        let recorded = record_bounce(&self.store, delivery, mail.received_at_unix_ms, report);
        recorded.await.map_err(|error| match error {
            QueueError::BounceRefused(BounceRefused::Waits) => BounceOutcome::Early,
            QueueError::BounceRefused(BounceRefused::FailedAlready) => BounceOutcome::FailedAlready,
            QueueError::BounceRefused(BounceRefused::NoSuchRecord) => BounceOutcome::UnknownRecord,
            error => failed(&error),
        })
    }
}

impl TakeBounces for Bounces {
    fn check(&self, token: &BounceToken) -> Result<DeliveryId, BounceRefusal> {
        let now = self.clock.now_unix_ms();
        match self.keys.check(&self.store, token, now) {
            Ok(BounceTokenCheck::Of(delivery)) => Ok(delivery),
            Ok(BounceTokenCheck::Forged) => Err(self.refuse(BounceOutcome::Forged)),
            Ok(BounceTokenCheck::NoSuchKey) => Err(self.refuse(BounceOutcome::UnknownKey)),
            Err(error) => {
                tracing::error!(%error, "a bounce token cannot be verified");
                Err(self.refuse(BounceOutcome::StoreFailed))
            }
        }
    }

    fn find(
        &self,
        delivery: DeliveryId,
    ) -> Pin<Box<dyn Future<Output = Result<Bounced, BounceRefusal>> + Send + '_>> {
        Box::pin(async move {
            let known = self.known(delivery).await;
            known.map_err(|outcome| self.refuse(outcome))
        })
    }

    fn not_received(&self, bounced: &Bounced) {
        let outcome = BounceOutcome::NotReceived;
        (self.happened)(outcome);
        let delivery = bounced.delivery;
        tracing::info!(%delivery, outcome = outcome.name(), "bounce refused");
    }

    fn take(&self, mail: BounceMail) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>> {
        Box::pin(async move {
            // One that is committed after that was there already when it comes again.
            let outcome = match timeout(SMTP_DELIVERY_TIMEOUT, self.attribute(&mail)).await {
                Ok(Ok(())) => BounceOutcome::Attributed,
                Ok(Err(outcome)) => outcome,
                Err(_) => BounceOutcome::StoreFailed,
            };
            (self.happened)(outcome);
            let (id, delivery) = (&mail.id, mail.bounced.delivery);
            tracing::info!(id, %delivery, outcome = outcome.name(), "bounce received");
            match outcome {
                BounceOutcome::Early | BounceOutcome::StoreFailed => BounceTaken::NotNow,
                _ => BounceTaken::Taken,
            }
        })
    }
}

/// What the message in `bytes` reports of `recipient`, if that is a failure.
/// `has_sender` tells whether its envelope had one.
fn reported(
    bytes: &[u8],
    recipient: &AddressKey,
    has_sender: bool,
) -> Result<BounceReport, BounceOutcome> {
    let report = delivery_report(bytes).ok_or(BounceOutcome::NoReport)?;
    // Anybody may have written the same words in an answer.
    if report.recipients.is_empty() || (report.source == ReportSource::Text && has_sender) {
        return Err(BounceOutcome::NoReport);
    }
    let is_ours = |address: &Option<ReportText>| {
        let key = address.as_ref().map(|text| AddressKey::of(text.as_str()));
        key.flatten().as_ref() == Some(recipient)
    };
    let is_final = |one: &&ReportedRecipient| is_ours(&one.address);
    let is_original =
        |one: &&ReportedRecipient| is_ours(&one.original) || is_ours(&one.original_decoded);
    let failed = || report.recipients.iter().filter(|one| one.has_failed());
    let Some(found) = failed()
        .find(is_final)
        .or_else(|| failed().find(is_original))
    else {
        let has_ours = report
            .recipients
            .iter()
            .any(|one| is_final(&one) || is_original(&one));
        return Err(match has_ours || failed().next().is_none() {
            true => BounceOutcome::NoFailure,
            false => BounceOutcome::AnotherRecipient,
        });
    };
    let is_another_address = !is_ours(&found.address);
    let host = |host: &Option<ReportText>| host.as_ref().map(|text| text.as_str().to_owned());
    let answer = found.diagnostic.as_ref();
    Ok(BounceReport {
        reporting_host: host(&report.reporting_mta),
        remote_host: host(&found.remote_mta),
        status: found.status.map(code),
        code: answer.and_then(|answer| answer.code),
        enhanced: answer.and_then(|answer| answer.enhanced).map(code),
        // It names the address, as a rule.
        text: answer
            .filter(|_| !is_another_address)
            .map(|answer| answer.text.as_str().to_owned()),
        is_another_address,
    })
}

fn code(reported: ReportedCode) -> EnhancedCode {
    EnhancedCode {
        class: reported.class,
        subject: reported.subject,
        detail: reported.detail,
    }
}
