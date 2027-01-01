//! What is known of an inbound message beside its body: its envelope, the
//! accounts that must get a copy, and what became of each. A stranger chose
//! nearly all of it, so every value is bounded, and no `Debug` shows one.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tabellarius_store::{CodecError, decode_payload, encode_payload};
use tabellarius_types::id::{AccountId, Id256Error, QueueBlobId};
use tabellarius_types::limits::{
    INBOUND_ADDRESS_MAX_BYTES, INBOUND_ENVELOPE_ID_MAX_BYTES, INBOUND_HELLO_MAX_BYTES,
    INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES, INBOUND_RECEIVED_ID_MAX_BYTES,
    INBOUND_RECEIVED_LINES_MAX, INBOUND_RECIPIENTS_MAX, INBOUND_TARGETS_MAX,
    SPAM_FINDINGS_RECORD_MAX_BYTES, TRACE_LINE_MAX_BYTES,
};
use tabellarius_types::peer::OriginalClient;

/// Declares the id of a message that is known by its body.
macro_rules! id_of_body {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(QueueBlobId);

        impl $name {
            pub(crate) const fn of_body(body: QueueBlobId) -> Self {
                Self(body)
            }

            /// The blob that holds the body while the message is open.
            pub(crate) const fn body(self) -> QueueBlobId {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, concat!(stringify!($name), "({})"), self)
            }
        }

        impl FromStr for $name {
            type Err = Id256Error;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                text.parse().map(Self)
            }
        }
    };
}

id_of_body! {
    /// The id of an inbound record: that of its body, drawn at random when the
    /// body was written, so it is known before the record commits and never
    /// comes back.
    InboundId
}

id_of_body! {
    /// The id of a message that leaves: that of its body, like [`InboundId`].
    OutboundId
}

impl OutboundId {
    /// The inbound record its local recipients have their copies from, if it
    /// has any: it was added in the same commit and shares the body.
    pub const fn inbound(self) -> InboundId {
        InboundId(self.0)
    }
}

/// What the peer said of a message, and what is known of the peer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// The address the peer came from.
    pub peer: IpAddr,
    /// The name the peer gave itself.
    pub hello: String,
    /// The client the message came from: the peer again, or the one a Trusted
    /// relay speaks for, as far as it is known.
    pub client: OriginalClient,
    /// The id in the `Received` header the server puts above the message.
    pub received_id: String,
    /// The lines of the value of that header as they were when the message
    /// came: every copy has the same ones, whenever it is delivered.
    pub received: Vec<String>,
    /// The size of the message as it came, in bytes: that of the body, known
    /// before it is read.
    pub size: u64,
    /// The sender, as the peer wrote it; `None` for the null reverse path.
    pub sender: Option<String>,
    /// Whether the peer said `SMTPUTF8`.
    pub smtputf8: bool,
    /// How much of the message a report returns (`RET`).
    pub returned: Option<Returned>,
    /// What a report calls the message (`ENVID`), decoded.
    pub id: Option<String>,
    /// The recipients taken, in the order they were named.
    pub recipients: Vec<Recipient>,
}

/// How much of a message a report about it returns (RFC 3461, section 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Returned {
    /// All of it.
    Full,
    /// Its headers.
    Headers,
}

/// A recipient as the peer gave it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    /// The address, as the peer wrote it.
    pub address: String,
    /// When the sender wants a report (`NOTIFY`), if it said.
    pub notify: Option<Notify>,
    /// The recipient as the first sender wrote it (`ORCPT`).
    pub original: Option<OriginalRecipient>,
}

/// When a report is wanted (RFC 3461, section 4.1); never when all are
/// `false`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notify {
    /// Once the message is delivered.
    pub success: bool,
    /// Once it cannot be.
    pub failure: bool,
    /// While it is late.
    pub delay: bool,
}

/// The value of `ORCPT` (RFC 3461, section 4.2).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalRecipient {
    /// The type of the address, as the peer wrote it.
    pub kind: String,
    /// The address, decoded.
    pub address: String,
}

/// An account that must get a copy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// The account.
    pub account: AccountId,
    /// The tag of the plus-address it was reached by: one text for all the
    /// accounts one address leads to, since they may be many.
    #[serde(with = "tag_text")]
    pub tag: Option<Arc<str>>,
}

/// A tag as an op holds it: its text, for each target.
mod tag_text {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        tag: &Option<Arc<str>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        tag.as_deref().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Arc<str>>, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?.map(Arc::from))
    }
}

impl fmt::Debug for Envelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Envelope")
            .field("recipients", &self.recipients.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Recipient").finish_non_exhaustive()
    }
}

impl fmt::Debug for OriginalRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OriginalRecipient")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Target")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// What the spam filter found in a message before it was accepted, in a format
/// of the crate `spam`: each copy is judged by it. Empty for a message an older
/// build accepted, which knew of none.
///
/// It may quote the message, so its `Debug` has its length.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Findings(pub Vec<u8>);

impl fmt::Debug for Findings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Findings({} bytes)", self.0.len())
    }
}

impl Findings {
    /// Refuses findings that are longer than a record may hold.
    pub(crate) fn check(&self) -> Result<(), InvalidMessage> {
        bounded("findings", self.0.len(), SPAM_FINDINGS_RECORD_MAX_BYTES)
    }
}

/// What became of the copy of one account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum Outcome {
    /// The account has it.
    Delivered,
    /// Nobody gets it. The sender was told that the message was taken, and
    /// is told nothing more.
    Dropped(DropReason),
}

/// Why a copy was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// The account was closed after the message was taken.
    AccountClosed,
    /// The account does not exist any more.
    NoSuchAccount,
}

/// A code of an outcome this build does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("no outcome of an inbound message has code {0}")]
pub struct UnknownOutcome(pub u8);

impl Outcome {
    /// The stored code of a target that has no outcome yet.
    pub(crate) const PENDING: u8 = 0;
}

impl From<Outcome> for u8 {
    /// The stored code: one is never reused.
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Delivered => 1,
            Outcome::Dropped(DropReason::AccountClosed) => 2,
            Outcome::Dropped(DropReason::NoSuchAccount) => 3,
        }
    }
}

impl TryFrom<u8> for Outcome {
    type Error = UnknownOutcome;

    fn try_from(code: u8) -> Result<Self, UnknownOutcome> {
        match code {
            1 => Ok(Outcome::Delivered),
            2 => Ok(Outcome::Dropped(DropReason::AccountClosed)),
            3 => Ok(Outcome::Dropped(DropReason::NoSuchAccount)),
            code => Err(UnknownOutcome(code)),
        }
    }
}

/// Why a message is not taken as it was given.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidMessage {
    /// It leads to no account.
    #[error("an inbound message needs a target")]
    NoTarget,
    /// It leads to more accounts than a record may name.
    #[error("an inbound message has {count} targets, and at most {INBOUND_TARGETS_MAX}")]
    TooManyTargets {
        /// How many.
        count: usize,
    },
    /// It names an account twice, which gets one copy.
    #[error("{account} is a target twice")]
    TargetTwice {
        /// The account.
        account: AccountId,
    },
    /// Its envelope has more recipients than a record may hold.
    #[error("an envelope has {count} recipients, and at most {INBOUND_RECIPIENTS_MAX}")]
    TooManyRecipients {
        /// How many.
        count: usize,
    },
    /// Its `Received` header has more lines than a record may hold.
    #[error("a trace header has {count} lines, and at most {INBOUND_RECEIVED_LINES_MAX}")]
    TooManyLines {
        /// How many.
        count: usize,
    },
    /// It leaves for nobody.
    #[error("a message that leaves needs a recipient")]
    NoRecipient,
    /// A recipient has no address two of them can be compared by
    /// ([`AddressKey`](tabellarius_types::address_key::AddressKey)), such as
    /// one at an address literal.
    #[error("recipient {place} of a message that leaves has no usable address")]
    Unroutable {
        /// Its place among the recipients, from 0.
        place: usize,
    },
    /// A value is longer than a record may hold.
    #[error("the {field} has {bytes} bytes, and at most {limit}")]
    TooLong {
        /// Which.
        field: &'static str,
        /// Its length.
        bytes: usize,
        /// The longest it may be.
        limit: usize,
    },
}

fn bounded(field: &'static str, bytes: usize, limit: usize) -> Result<(), InvalidMessage> {
    if bytes > limit {
        return Err(InvalidMessage::TooLong {
            field,
            bytes,
            limit,
        });
    }
    Ok(())
}

/// The first byte of the envelope a row holds: the version of what follows.
/// The rows of the open records outlive an update, so a build that changes
/// [`Envelope`], or a type in it, writes another version and still reads those
/// before. This one has the findings after the envelope.
const ENVELOPE_VERSION: u8 = 2;

/// The version that has the envelope alone.
const ENVELOPE_ALONE: u8 = 1;

/// Why the envelope of a row cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    /// It has no version.
    #[error("it is empty")]
    Empty,
    /// It was written by a later build.
    #[error("this build does not know its version {0}")]
    UnknownVersion(u8),
    /// Its bytes are not those of its version.
    #[error(transparent)]
    Codec(#[from] CodecError),
}

/// `value` as a row holds it, behind the version of its form.
pub(crate) fn versioned(version: u8, value: &impl Serialize) -> Result<Vec<u8>, CodecError> {
    let mut row = vec![version];
    row.extend(encode_payload(value)?);
    Ok(row)
}

impl Envelope {
    /// The envelope and what goes with it, as a row holds them.
    pub(crate) fn to_row(&self, findings: &Findings) -> Result<Vec<u8>, CodecError> {
        versioned(ENVELOPE_VERSION, &(self, findings))
    }

    /// What a row holds as `row`.
    pub(crate) fn from_row(row: &[u8]) -> Result<(Self, Findings), EnvelopeError> {
        match row.split_first() {
            None => Err(EnvelopeError::Empty),
            Some((&ENVELOPE_VERSION, both)) => Ok(decode_payload(both)?),
            Some((&ENVELOPE_ALONE, envelope)) => {
                Ok((decode_payload(envelope)?, Findings::default()))
            }
            Some((&version, _)) => Err(EnvelopeError::UnknownVersion(version)),
        }
    }

    /// Refuses an envelope that goes past a limit.
    pub(crate) fn check(&self) -> Result<(), InvalidMessage> {
        let count = self.recipients.len();
        if count > INBOUND_RECIPIENTS_MAX {
            return Err(InvalidMessage::TooManyRecipients { count });
        }
        let length = |text: &Option<String>| text.as_ref().map_or(0, String::len);
        bounded("peer name", self.hello.len(), INBOUND_HELLO_MAX_BYTES)?;
        bounded(
            "client name",
            length(&self.client.helo),
            INBOUND_HELLO_MAX_BYTES,
        )?;
        bounded(
            "received id",
            self.received_id.len(),
            INBOUND_RECEIVED_ID_MAX_BYTES,
        )?;
        let lines = self.received.len();
        if lines > INBOUND_RECEIVED_LINES_MAX {
            return Err(InvalidMessage::TooManyLines { count: lines });
        }
        for line in &self.received {
            bounded("received line", line.len(), TRACE_LINE_MAX_BYTES)?;
        }
        bounded("sender", length(&self.sender), INBOUND_ADDRESS_MAX_BYTES)?;
        bounded(
            "envelope id",
            length(&self.id),
            INBOUND_ENVELOPE_ID_MAX_BYTES,
        )?;
        self.recipients.iter().try_for_each(Recipient::check)
    }
}

impl Recipient {
    fn check(&self) -> Result<(), InvalidMessage> {
        bounded("recipient", self.address.len(), INBOUND_ADDRESS_MAX_BYTES)?;
        let original = self.original.as_ref();
        bounded(
            "original recipient",
            original.map_or(0, |original| original.kind.len() + original.address.len()),
            INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES,
        )
    }
}

/// `targets` in the order a record keeps them, that of the ids of the
/// accounts, once they are at least one, not too many and no account twice.
pub(crate) fn checked_targets(mut targets: Vec<Target>) -> Result<Vec<Target>, InvalidMessage> {
    if targets.is_empty() {
        return Err(InvalidMessage::NoTarget);
    }
    if targets.len() > INBOUND_TARGETS_MAX {
        return Err(InvalidMessage::TooManyTargets {
            count: targets.len(),
        });
    }
    targets.sort_unstable_by_key(|target| target.account);
    if let Some(twice) = targets
        .windows(2)
        .find(|pair| pair[0].account == pair[1].account)
    {
        return Err(InvalidMessage::TargetTwice {
            account: twice[0].account,
        });
    }
    for target in &targets {
        let tag = target.tag.as_ref().map_or(0, |tag| tag.len());
        bounded("tag", tag, INBOUND_ADDRESS_MAX_BYTES)?;
    }
    Ok(targets)
}
