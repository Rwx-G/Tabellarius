//! The messages in transit of Tabellarius (layer L2, AD-8), in `queue.db`
//! and `queue/blobs/`, under the server DEK: the inbound messages that lead to
//! several accounts, and those that leave.
//!
//! # A message for several accounts
//!
//! Such a message takes a commit in the database of each account, and its
//! sender gets one reply. [`accept`] makes the message durable in between, as
//! one record: the body, stored once, the [`Envelope`], what the spam filter
//! found ([`Findings`]), and the accounts that must get a copy ([`Target`]). The reply waits for that one commit. This
//! crate never delivers: whoever does says what became of each copy
//! ([`set_outcomes`], or [`outcome_op`] in a batch of its own).
//!
//! # The life of a record
//!
//! - It is open while an account waits for its [`Outcome`]. [`open_records`]
//!   lists the open ones and [`count_open`] counts them. [`waiting`] gives the
//!   targets of one that still wait, [`record`] and [`read_body`] read one.
//! - An outcome is set once. The same one again changes nothing, so a flow
//!   that a crash cut short is run again as a whole; another one is refused.
//! - The commit of the last outcome closes the record, which loses its
//!   envelope and its body there. The file of the body is deleted right
//!   after. When a crash prevents it, the blob collection deletes the file.
//! - What remains, the accounts and their outcomes, is deleted by [`prune`]
//!   once
//!   [`INBOUND_RECORD_RETENTION`](tabellarius_types::limits::INBOUND_RECORD_RETENTION)
//!   passed.
//!
//! The op log keeps the envelope until it is truncated, as it keeps whatever
//! an op held.
//!
//! A record names accounts by their ids and knows nothing else of them: one
//! that is deleted meanwhile stays in it, for the delivery to drop its copy.
//!
//! # What the flow that delivers a record relies on
//!
//! - Its intent starts in the commit that adds the record ([`accept`]), under
//!   an id made from the one of the record. So a record it does not find
//!   ([`QueueError::NoSuchRecord`]) was there, was closed, and was pruned
//!   since: the flow is done. That happens to a flow that never expires, or
//!   when the clock was behind as the record closed, since the retention
//!   counts from the time of its last outcome.
//! - An open record keeps its body, or is the trace of its loss: a body that
//!   cannot be read ([`QueueError::Body`]) closes nothing by itself, because
//!   the message was acknowledged.
//! - [`accept`] runs in a task that the end of the SMTP session does not stop.
//!
//! # A message that leaves
//!
//! [`submit`] makes it durable in one commit: the message with its body, and a
//! Delivery record for each recipient. The local recipients of a message have
//! their copies from an inbound record of the same commit, with the same id and
//! the same body.
//!
//! - An external recipient waits until an attempt ends it. [`Outbound`] says who
//!   is due, gives each to one attempt at a time ([`Claim`]) and commits what
//!   that gave. It is tried again at growing pauses until its message expires.
//! - A local one ends in the commit of the last outcome of its accounts.
//! - The commit that ends the last recipient closes the message, which loses
//!   its envelope and its body there. The file of the body stays for as long as
//!   the message or the inbound record names it.
//! - What remains is the Delivery history: [`search_history`] finds records,
//!   [`read_delivery`] reads one as people see it and [`delivery_record`] what
//!   happened to one recipient, and [`prune_history`] deletes what is older than
//!   the Operator wants it.
//! - Where each try went, and how the connection was protected, is in a journal
//!   beside it ([`record_attempts`], [`attempts()`]), which goes with it
//!   ([`AttemptSweep`]).
//! - The policies the domains of the recipients publish for how that is done are
//!   in another one ([`MtaStsPolicies`]), until they expire, and the mail servers
//!   that TLS as it is offered did not reach in a third ([`TlsFallbacks`]).
//!
//! A receiver may still give a message up that it took. Its report comes by mail,
//! to an address made for that one Delivery record: [`sent_delivery`] says what
//! that address is of, and [`Outbound::record_bounce`] adds the event, once, and only to a
//! record that was delivered.
//!
//! A recipient of List mail may ask for no more of it: [`Unsubscribes`] puts them
//! on the Suppression list of the identity, adds an event that changes no status,
//! and ends the copies that wait for them.
//!
//! [`SendingCounts`] says whether a Sending identity may write to that many
//! recipients now: whoever submits takes the places first. Nothing else here
//! checks who may send what, and nothing here speaks SMTP.
//!
//! # A failure for good
//!
//! [`Judgment`] says what a failure is about, from the codes in
//! [`FAILURE_CLASSES`] and the known answers in [`KNOWN_ANSWERS`]. An address
//! that is none goes on the Suppression list of the identity, which `identity`
//! keeps in the same database, as it does the recipients of List mail. It gets there
//! in the commit that ends the recipient ([`Outbound::finish`]).
//! `docs/operations/bounces.md` has the table.
//!
//! - Who is on the list is refused as a message is submitted: [`Outbound::suppression`]
//!   looks there. The Delivery record of the refusal is added with the message the
//!   others have ([`suppressed_op`]), or without one ([`record_suppressed`]).
//! - Who waits already ends before the next attempt, or just before their turn in
//!   it ([`Outbound::look_up`]).
//! - What the policy of a receiver refused is for the Administrator:
//!   [`policy_failures`] reads it from the history.
//!
//! [`Reply::cause`] and [`BounceReport::cause`] say in words what such an answer
//! means, for [`read_delivery`]; `docs/operations/delivery-history.md` has all of
//! that table.
//!
//! # What a record costs
//!
//! Only acceptance, submission, the records of what was refused there and the
//! bounces grow storage ([`StorageEffect`](tabellarius_store::StorageEffect)):
//! outcomes, the results of attempts, expiry and pruning are declared not to, for the
//! reserve of free disk space that will refuse the first four and let the others pass
//! (FR-64). Nothing refuses yet: on a full disk, each write goes as far as it finds
//! room.
//!
//! Of all this the counts of the Sending identities alone are read when the
//! server starts, those of a day. What is open or due is found by an index, so
//! what is closed slows neither.

#![forbid(unsafe_code)]

mod attempts;
mod bounces;
mod claims;
mod failure_classes;
mod fallbacks;
mod history;
mod inbound;
mod known_answers;
mod message;
mod ops;
mod outbound;
mod outbound_message;
mod outbound_ops;
mod policies;
mod policy_failures;
mod sending_counts;
mod sql;
mod suppressed;
#[cfg(test)]
mod tests;
mod unsubscribes;

pub use attempts::{
    AppliedPolicy, Attempt, AttemptDetail, AttemptSweep, Downgrade, FallbackCause, PolicyMode,
    Protection, TlsFailure, TlsFailureKind, TlsWay, attempts, record_attempts,
};
pub use bounces::{BounceRefused, BounceReport, RecordBounce, SentDelivery, sent_delivery};
pub use claims::{Claim, ClaimedRecipient, LookedUp, Outbound, WaitingRecipients};
pub use failure_classes::{ClassRow, Codes, FAILURE_CLASSES, FailureClass, Judgment};
pub use fallbacks::{FallbackNotKept, TlsFallback, TlsFallbacks};
pub use history::{
    DeliveryHistory, DeliveryStep, DeliverySummary, HistoryPage, HistoryPosition, HistoryQuery,
    InvalidPlace, SentMessage, StepPosition, read_delivery, search_history,
};
pub use inbound::{
    InboundMessage, InboundRecord, OpenRecord, QueueError, RecordState, RecordedTarget, Waiting,
    accept, count_open, delete_released_body, open_records, outcome_op, prune, read_body, record,
    set_outcomes, waiting,
};
pub use known_answers::{KNOWN_ANSWERS, KnownAnswer, KnownCause, KnownCodes};
pub use message::{
    DropReason, Envelope, EnvelopeError, Findings, InboundId, InvalidMessage, Notify,
    OriginalRecipient, OutboundId, Outcome, Recipient, Returned, Target, UnknownOutcome,
};
pub use ops::{
    AcceptInbound, OutcomeRefused, Position, PruneInbound, QueueFamily, QueueOp, QueueOpError,
    SetInboundOutcome,
};
pub use outbound::{
    delivery_record, prune_history, read_outbound_body, spool_outbound_body, submit,
};
pub use outbound_message::{
    Answer, AnsweredCommand, AttemptResult, DamagedRow, DeliveryEvent, DeliveryRecord,
    DeliveryStatus, EnhancedCode, EventDetail, OutboundEnvelope, OutboundMessage,
    OutboundRecipient, OwnCause, Reply, Route, Source, TlsRequirement,
};
pub use outbound_ops::{ExpireOutbound, FinishAttempt, PruneOutbound, SubmitOutbound};
pub use policies::{MtaStsPolicies, PolicyNotKept, StoredPolicy};
pub use policy_failures::{PolicyFailures, policy_failures};
pub use sending_counts::{NoPlaces, Places, SendingCounts, SendingPeriod};
/// What [`SuppressedBy`] names.
pub use tabellarius_identity::SuppressionCause;

pub use suppressed::{
    EndSuppressed, PruneSuppressed, RecordSuppressed, SuppressedBy, SuppressedRecipient,
    record_suppressed, suppressed_op,
};
pub use unsubscribes::{RecordUnsubscribe, UnsubscribeWay, Unsubscribes};
