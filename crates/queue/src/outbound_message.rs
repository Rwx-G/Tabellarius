//! What is known of a message that leaves beside its body, and what became of
//! it for each recipient. Rows hold the codes of the enums here, and one is
//! never reused; what may grow is behind a version. No `Debug` shows an address
//! or what a receiver answered.

use std::fmt;
use std::num::NonZeroU64;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tabellarius_store::{CodecError, decode_payload};
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{
    OUTBOUND_ANSWER_TEXT_MAX_BYTES, OUTBOUND_HOST_MAX_BYTES, OUTBOUND_REMOTE_ID_MAX_BYTES,
};
use tabellarius_types::sending::SendingIdentityType;

use crate::bounces::BounceReport;
use crate::message::{
    Envelope, EnvelopeError, Notify, OriginalRecipient, OutboundId, Recipient, Returned, Target,
    versioned,
};
use crate::ops::stored;
use crate::suppressed::SuppressedBy;
use crate::unsubscribes::UnsubscribeWay;

/// Why a row of the messages that leave cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum DamagedRow {
    /// It holds an id nothing of this crate wrote.
    #[error("it holds an id that is none")]
    Id,
    /// It holds a code this build does not know.
    #[error("no {what} has code {code}")]
    Code {
        /// What it is a code of.
        what: &'static str,
        /// The code.
        code: u8,
    },
    /// It holds a domain that is none.
    #[error("it holds a domain that is none")]
    Domain,
    /// Its envelope, its parameters or its detail cannot be read.
    #[error(transparent)]
    Versioned(#[from] EnvelopeError),
}

/// Declares an enum with the code a row and an op hold of each value.
macro_rules! coded {
    ($(#[$doc:meta])* $name:ident, $what:literal: $($(#[$about:meta])* $value:ident = $code:literal,)*) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "u8", into = "u8")]
        pub enum $name {
            $($(#[$about])* $value,)*
        }

        impl $name {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$value,)*];
        }

        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$value => $code,)*
                }
            }
        }

        impl TryFrom<u8> for $name {
            type Error = $crate::DamagedRow;

            fn try_from(code: u8) -> Result<Self, $crate::DamagedRow> {
                match code {
                    $($code => Ok($name::$value),)*
                    code => Err($crate::DamagedRow::Code { what: $what, code }),
                }
            }
        }
    };
}
pub(crate) use coded;

coded! {
    /// Whether a message may leave over a connection without TLS.
    TlsRequirement, "TLS requirement":
    /// It may, when the receiver offers none and no policy of it forbids that.
    Opportunistic = 1,
    /// It may not.
    Required = 2,
}

coded! {
    /// What happened to a message on its way to one recipient, and thus where
    /// it stands: the last event is the status, but for those that say never.
    DeliveryStatus, "status of a delivery":
    /// It was submitted. Never the status, for [`Self::Queued`] comes with it.
    Submitted = 1,
    /// It is on stable storage and waits for a first attempt.
    Queued = 2,
    /// An attempt failed for now, and another one comes.
    Deferred = 3,
    /// The receiver took it, or an account of this server has it.
    Delivered = 4,
    /// The receiver refused it for good during the attempt.
    BouncedSync = 5,
    /// Its time in the queue was over.
    Expired = 6,
    /// Every account of the local recipient was closed or gone meanwhile.
    Dropped = 7,
    /// The receiver had taken it, and reported by mail that it gave it up.
    BouncedAsync = 8,
    /// The Suppression list of its identity had the recipient, so nothing was
    /// sent to it.
    Suppressed = 9,
    /// The recipient asked for no more mail of its sender, by this message. Never
    /// the status, which stays what it was.
    Unsubscribed = 10,
}

impl DeliveryStatus {
    /// Its name, as people give and read it.
    ///
    /// ```
    /// use tabellarius_queue::DeliveryStatus;
    ///
    /// assert_eq!(DeliveryStatus::BouncedSync.name(), "bounced-sync");
    /// assert_eq!(DeliveryStatus::named("expired"), Some(DeliveryStatus::Expired));
    /// assert_eq!(DeliveryStatus::named("gone"), None);
    /// ```
    pub const fn name(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Queued => "queued",
            Self::Deferred => "deferred",
            Self::Delivered => "delivered",
            Self::BouncedSync => "bounced-sync",
            Self::Expired => "expired",
            Self::Dropped => "dropped",
            Self::BouncedAsync => "bounced-async",
            Self::Suppressed => "suppressed",
            Self::Unsubscribed => "unsubscribed",
        }
    }

    /// The one of this name.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|it| it.name() == name)
    }

    /// Those a record can have: a submission is only ever its first event, and an
    /// unsubscribe changes none.
    pub fn of_records() -> impl Iterator<Item = Self> {
        let all = Self::ALL.iter().copied();
        all.filter(|it| !matches!(it, Self::Submitted | Self::Unsubscribed))
    }
}

coded! {
    /// What the receiver answered to.
    AnsweredCommand, "command":
    /// The connection.
    Connect = 1,
    /// `EHLO` or `HELO`.
    Hello = 2,
    /// `STARTTLS`.
    StartTls = 3,
    /// `MAIL FROM`.
    MailFrom = 4,
    /// `RCPT TO`.
    RcptTo = 5,
    /// `DATA`.
    Data = 6,
    /// The end of the message.
    EndOfData = 7,
}

/// Who had a message sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// An application, with the credentials of this Sending identity.
    Identity(SendingIdentityId),
}

impl Source {
    /// The code of the origin and the id of the submitter, as rows hold them.
    pub(crate) fn to_columns(self) -> (u8, i64) {
        match self {
            Source::Identity(identity) => (1, stored(identity)),
        }
    }

    pub(crate) fn from_columns(origin: u8, submitter: i64) -> Result<Self, DamagedRow> {
        match origin {
            1 => id_of(submitter).map(Source::Identity),
            code => Err(DamagedRow::Code {
                what: "origin",
                code,
            }),
        }
    }
}

/// The id a row holds as `value`.
pub(crate) fn id_of<I: AllocatedId>(value: i64) -> Result<I, DamagedRow> {
    NonZeroU64::new(value.cast_unsigned())
        .map(I::from_allocated)
        .ok_or(DamagedRow::Id)
}

/// A message to queue.
pub struct OutboundMessage<S> {
    /// Who has it sent.
    pub source: Source,
    /// What they send. The external recipients of List mail are noted in the same
    /// commit, for the links its copies have.
    pub kind: SendingIdentityType,
    /// What the submitter said of it. The address of the client goes into the
    /// inbound record of the local recipients alone. Its own list of
    /// recipients is not looked at.
    pub envelope: Envelope,
    /// Its recipients, no two of them the same address.
    pub recipients: Vec<OutboundRecipient>,
    /// What the copies of the local recipients are judged by.
    pub findings: crate::Findings,
    /// Whether it may leave without TLS.
    pub tls: TlsRequirement,
    /// When it was submitted, UTC Unix milliseconds: it is due at once.
    pub submitted_at_unix_ms: i64,
    /// When what still waits is given up, UTC Unix milliseconds.
    pub expires_at_unix_ms: i64,
    /// Makes a reader of its bytes, from the first one each time it is
    /// called: they are read again when the key they were sealed under
    /// retired. Whoever took the message bounded its size.
    pub body: S,
}

/// A recipient with its way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundRecipient {
    /// The recipient as the submitter gave it.
    pub recipient: Recipient,
    /// Where it leads.
    pub route: Route,
}

/// Where a recipient leads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// To the servers of its domain.
    External,
    /// To accounts of this server, each once. One that several recipients lead
    /// to gets one copy, with the tag it has the first time.
    Local(Vec<Target>),
}

/// What every attempt to deliver a message needs of its envelope.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundEnvelope {
    /// Whether the submitter said `SMTPUTF8`.
    pub smtputf8: bool,
    /// Whether the text has a byte past ASCII, seen as it was written: a
    /// receiver without `8BITMIME` cannot have it as it is.
    pub has_eight_bit: bool,
    /// How much of the message a report returns (`RET`).
    pub returned: Option<Returned>,
    /// What a report calls the message (`ENVID`), decoded.
    pub id: Option<String>,
    /// The lines of the `Received` header to put above the text.
    pub received: Vec<String>,
}

const OUTBOUND_ENVELOPE_VERSION: u8 = 1;
const PARAMETERS_VERSION: u8 = 1;
const DETAIL_VERSION: u8 = 1;
/// The report alone: a bounce has nothing else.
const REPORT_VERSION: u8 = 2;
/// What suppressed the recipient, alone too.
const SUPPRESSED_VERSION: u8 = 3;
/// The way in alone: an unsubscribe has nothing else.
const UNSUBSCRIBE_VERSION: u8 = 4;

/// The value of `row`, which has `version`.
pub(crate) fn of_version<T: for<'de> Deserialize<'de>>(
    row: &[u8],
    version: u8,
) -> Result<T, EnvelopeError> {
    match row.split_first() {
        None => Err(EnvelopeError::Empty),
        Some((&first, value)) if first == version => Ok(decode_payload(value)?),
        Some((&other, _)) => Err(EnvelopeError::UnknownVersion(other)),
    }
}

impl OutboundEnvelope {
    pub(crate) fn to_row(&self) -> Result<Vec<u8>, CodecError> {
        versioned(OUTBOUND_ENVELOPE_VERSION, self)
    }

    pub(crate) fn from_row(row: &[u8]) -> Result<Self, EnvelopeError> {
        of_version(row, OUTBOUND_ENVELOPE_VERSION)
    }
}

impl fmt::Debug for OutboundEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundEnvelope")
            .field("smtputf8", &self.smtputf8)
            .field("has_eight_bit", &self.has_eight_bit)
            .finish_non_exhaustive()
    }
}

/// The DSN parameters of a recipient that waits, as its row holds them.
type Parameters = (Option<Notify>, Option<OriginalRecipient>);

pub(crate) fn parameters_to_row(recipient: &Recipient) -> Result<Vec<u8>, CodecError> {
    versioned(PARAMETERS_VERSION, &(recipient.notify, &recipient.original))
}

pub(crate) fn parameters_from_row(row: &[u8]) -> Result<Parameters, EnvelopeError> {
    of_version(row, PARAMETERS_VERSION)
}

/// An enhanced status code (RFC 3463).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnhancedCode {
    /// Whether it is a success, or a failure for now or for good.
    pub class: u8,
    /// What it is about.
    pub subject: u16,
    /// What of it.
    pub detail: u16,
}

coded! {
    /// Why this server ended an attempt without the reply of a receiver that
    /// decides.
    OwnCause, "cause":
    /// No server of the domain took a connection.
    NotReached = 1,
    /// The domain says that it takes no mail (RFC 7505).
    NoMx = 2,
    /// The servers left of the domain are this one.
    OnlyOurselves = 3,
    /// The message is larger than the receiver takes.
    MessageTooLarge = 4,
    /// The message has 8-bit text, and no receiver takes it.
    ExtensionMissing = 5,
    /// The domain does not exist, or has neither a server nor an address.
    DomainAbsent = 6,
    /// No server of the domain has an address that can be reached.
    NoAddress = 7,
    /// The DNS did not say where the domain takes its mail.
    NoDnsAnswer = 8,
    /// The connection ended, was silent for too long, or had replies that are
    /// none.
    ConnectionLost = 9,
    /// The message could not leave over TLS, and without it was not to leave, was
    /// refused, or was not tried.
    TlsFailed = 10,
    /// An address or a header needs `SMTPUTF8`, and no receiver has it.
    Utf8Missing = 11,
    /// This server failed.
    Internal = 12,
    /// A line of the message ends with a CR or an LF alone, where some servers
    /// see the end of a line and others do not.
    LineEnds = 13,
    /// The MTA-STS policy of the domain lets the mail go to none of the servers
    /// that are left, or not the way they take it.
    MtaStsUnmet = 14,
    /// This server could not tell whether the domain has an MTA-STS policy, or
    /// what it asks.
    MtaStsUnknown = 15,
    /// None of the DKIM keys that sign for the author can be used. The message
    /// waits: unsigned, it could be refused for good.
    DkimKeysUnusable = 16,
    /// The servers that are left have TLSA records, and take no mail over TLS
    /// with a certificate that matches one.
    DaneUnmet = 17,
    /// Whether the servers that are left have TLSA records cannot be told.
    DaneUnknown = 18,
    /// The connection, or the time of the attempt, ended before the recipient was
    /// named to a server.
    NoTurn = 19,
}

impl OwnCause {
    /// What a report says of it (RFC 3463, with RFC 7504 and RFC 7505). The
    /// class is that of the result: `is_final` for one that is not tried
    /// again.
    pub const fn enhanced(self, is_final: bool) -> EnhancedCode {
        let (subject, detail) = match self {
            Self::NotReached => (4, 1),
            Self::NoMx => (1, 10),
            Self::OnlyOurselves => (4, 6),
            Self::MessageTooLarge => (3, 4),
            Self::ExtensionMissing => (6, 3),
            Self::DomainAbsent => (1, 2),
            Self::NoAddress => (4, 4),
            Self::NoDnsAnswer | Self::DaneUnknown => (4, 3),
            Self::ConnectionLost | Self::NoTurn => (4, 2),
            Self::TlsFailed | Self::MtaStsUnmet | Self::DaneUnmet => (7, 5),
            Self::Utf8Missing => (6, 7),
            Self::Internal | Self::MtaStsUnknown => (3, 0),
            Self::LineEnds => (6, 0),
            Self::DkimKeysUnusable => (7, 5),
        };
        EnhancedCode {
            class: if is_final { 5 } else { 4 },
            subject,
            detail,
        }
    }
}

/// What decided over an attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    /// The reply of a receiver. One that holds for many recipients is held once.
    Reply(#[serde(with = "shared")] Arc<Reply>),
    /// A cause of our own.
    Own(OwnCause),
}

/// Writes what is shared as if it was not.
mod shared {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<T, S>(shared: &Arc<T>, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: Serialize + ?Sized,
        S: Serializer,
    {
        T::serialize(shared, serializer)
    }

    pub(super) fn deserialize<'de, T, D>(deserializer: D) -> Result<Arc<T>, D::Error>
    where
        T: ?Sized,
        Box<T>: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Box::<T>::deserialize(deserializer).map(Arc::from)
    }
}

/// What a receiver replied.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    /// The host that replied. It is cut to [`OUTBOUND_HOST_MAX_BYTES`].
    #[serde(with = "shared")]
    pub host: Arc<str>,
    /// What it answered to.
    pub command: AnsweredCommand,
    /// The code.
    pub code: u16,
    /// The enhanced code, if it gave one.
    pub enhanced: Option<EnhancedCode>,
    /// The text, which is cut to [`OUTBOUND_ANSWER_TEXT_MAX_BYTES`].
    pub text: String,
    /// The id it gave the message in its own queue, which is cut to
    /// [`OUTBOUND_REMOTE_ID_MAX_BYTES`].
    pub remote_id: Option<String>,
}

impl fmt::Debug for Reply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reply")
            .field("command", &self.command)
            .field("code", &self.code)
            .field("enhanced", &self.enhanced)
            .finish_non_exhaustive()
    }
}

impl Reply {
    fn is_within_limits(&self) -> bool {
        let id = self.remote_id.as_deref().unwrap_or_default();
        self.host.len() <= OUTBOUND_HOST_MAX_BYTES
            && self.text.len() <= OUTBOUND_ANSWER_TEXT_MAX_BYTES
            && id.len() <= OUTBOUND_REMOTE_ID_MAX_BYTES
    }
}

impl From<Reply> for Answer {
    fn from(reply: Reply) -> Self {
        Self::Reply(Arc::new(reply))
    }
}

impl Answer {
    /// Without what a stranger wrote past the limits.
    pub(crate) fn cut(self) -> Self {
        let cut = |text: &mut String, most| text.truncate(text.floor_char_boundary(most));
        match self {
            Self::Reply(reply) if !reply.is_within_limits() => {
                let mut reply = Arc::unwrap_or_clone(reply);
                let host = reply.host.floor_char_boundary(OUTBOUND_HOST_MAX_BYTES);
                reply.host = reply.host[..host].into();
                cut(&mut reply.text, OUTBOUND_ANSWER_TEXT_MAX_BYTES);
                if let Some(id) = &mut reply.remote_id {
                    cut(id, OUTBOUND_REMOTE_ID_MAX_BYTES);
                }
                reply.into()
            }
            within => within,
        }
    }
}

/// What an attempt gave for one recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptResult {
    /// The receiver took the message.
    Delivered(Answer),
    /// It did not for now, or nobody could be asked.
    Deferred(Answer),
    /// It refused for good.
    Refused(Answer),
}

impl AttemptResult {
    /// What decided.
    pub const fn answer(&self) -> &Answer {
        match self {
            Self::Delivered(answer) | Self::Deferred(answer) | Self::Refused(answer) => answer,
        }
    }

    pub(crate) fn cut(self) -> Self {
        match self {
            Self::Delivered(answer) => Self::Delivered(answer.cut()),
            Self::Deferred(answer) => Self::Deferred(answer.cut()),
            Self::Refused(answer) => Self::Refused(answer.cut()),
        }
    }
}

/// What is known of an event beside its time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventDetail {
    /// Which try it is of, from 1; for an expiry, the last one.
    pub number: Option<u32>,
    /// What decided over that try.
    pub answer: Option<Answer>,
    /// When the next attempt is due, after one that failed for now.
    pub next_attempt_at_unix_ms: Option<i64>,
    /// What the receiver reported, for a bounce, which has nothing else.
    #[serde(skip)]
    pub report: Option<Box<BounceReport>>,
    /// What kept the recipient from being written to, when something did: there
    /// is nothing else then.
    #[serde(skip)]
    pub suppressed_by: Option<SuppressedBy>,
    /// How the recipient asked, for an unsubscribe, which has nothing else.
    #[serde(skip)]
    pub unsubscribed_by: Option<UnsubscribeWay>,
}

impl EventDetail {
    pub(crate) fn to_row(&self) -> Result<Vec<u8>, CodecError> {
        match (&self.report, &self.suppressed_by, &self.unsubscribed_by) {
            (Some(report), _, _) => versioned(REPORT_VERSION, report),
            (None, Some(by), _) => versioned(SUPPRESSED_VERSION, by),
            (None, None, Some(way)) => versioned(UNSUBSCRIBE_VERSION, way),
            (None, None, None) => versioned(DETAIL_VERSION, self),
        }
    }

    pub(crate) fn from_row(row: &[u8]) -> Result<Self, EnvelopeError> {
        match row.first() {
            Some(&REPORT_VERSION) => Ok(Self {
                report: Some(of_version(row, REPORT_VERSION)?),
                ..Self::default()
            }),
            Some(&SUPPRESSED_VERSION) => Ok(Self {
                suppressed_by: Some(of_version(row, SUPPRESSED_VERSION)?),
                ..Self::default()
            }),
            Some(&UNSUBSCRIBE_VERSION) => Ok(Self {
                unsubscribed_by: Some(of_version(row, UNSUBSCRIBE_VERSION)?),
                ..Self::default()
            }),
            _ => of_version(row, DETAIL_VERSION),
        }
    }
}

/// An event of a Delivery record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryEvent {
    /// What happened.
    pub kind: DeliveryStatus,
    /// When, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// What is known of it.
    pub detail: EventDetail,
}

/// What became of one message for one recipient.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliveryRecord {
    /// Its id.
    pub id: DeliveryId,
    /// The message, if one was queued.
    pub message: Option<OutboundId>,
    /// Who had it sent.
    pub source: Source,
    /// The recipient, as the submitter wrote it.
    pub recipient: String,
    /// When it was submitted, UTC Unix milliseconds.
    pub submitted_at_unix_ms: i64,
    /// Where it stands.
    pub status: DeliveryStatus,
    /// Since when, UTC Unix milliseconds.
    pub status_at_unix_ms: i64,
    /// What happened to it, in order.
    pub events: Vec<DeliveryEvent>,
}

impl fmt::Debug for DeliveryRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveryRecord")
            .field("id", &self.id)
            .field("message", &self.message)
            .field("status", &self.status)
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}
