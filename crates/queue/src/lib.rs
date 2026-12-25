//! The messages in transit of Tabellarius (layer L2, AD-8), in `queue.db`
//! and `queue/blobs/`, under the server DEK: so far the inbound messages that
//! lead to several accounts.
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
//! # What a record costs
//!
//! Only acceptance grows storage ([`StorageEffect`](tabellarius_store::StorageEffect)):
//! outcomes and pruning are declared not to, for the reserve of free disk
//! space that will refuse the first and let the others pass (FR-64). Nothing
//! refuses yet: on a full disk, each write goes as far as it finds room.
//!
//! Nothing here is read when the server starts, and the open records are
//! found by an index, so the closed ones slow neither.

#![forbid(unsafe_code)]

mod inbound;
mod message;
mod ops;
mod sql;
#[cfg(test)]
mod tests;

pub use inbound::{
    InboundMessage, InboundRecord, OpenRecord, QueueError, RecordState, RecordedTarget, Waiting,
    accept, count_open, delete_released_body, open_records, outcome_op, prune, read_body, record,
    set_outcomes, waiting,
};
pub use message::{
    DropReason, Envelope, EnvelopeError, Findings, InboundId, InvalidMessage, Notify,
    OriginalRecipient, Outcome, Recipient, Returned, Target, UnknownOutcome,
};
pub use ops::{
    AcceptInbound, OutcomeRefused, Position, PruneInbound, QueueFamily, QueueOp, QueueOpError,
    SetInboundOutcome,
};
