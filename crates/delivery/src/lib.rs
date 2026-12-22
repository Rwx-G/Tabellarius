//! Local delivery (AD-28): the one way a message gets into an account,
//! whoever hands it over, so that none skips a step of the pipeline.
//!
//! [`Delivery::deliver`] takes a message to one account and answers once it
//! is on stable storage, or that it was not delivered. Its steps:
//!
//! 1. It waits for its turn: how many messages are read at once is bounded,
//!    and so is the memory they hold together
//!    ([`DELIVERIES_READ_AT_ONCE`](tabellarius_types::limits::DELIVERIES_READ_AT_ONCE),
//!    [`DELIVERY_MEMORY_BYTES`](tabellarius_types::limits::DELIVERY_MEMORY_BYTES)).
//!    Large messages have a share of both, and never keep a small one
//!    waiting for them.
//! 2. The recipients are looked up again, on one snapshot of the directory.
//! 3. The trace headers are put before the message, and what it says about
//!    itself is read (`mime`).
//! 4. The steps of [`Step`] come here, each with the story that brings it.
//! 5. The bytes are written as a blob, sealed and synced.
//! 6. The op that names the blob is committed, then the answer is given.
//!
//! Reading, sealing and syncing run on the blocking pool of the store. A
//! caller that drops its future stops the delivery between two steps: a
//! message is then in the account whole or not at all, and a blob nothing
//! names is collected.
//!
//! Each error may be logged: none holds an address, a subject, a file name
//! or other text of a message. Those of the store may name an account, a
//! blob, an op or a file of the data directory, by the ids the server gave
//! them.

#![forbid(unsafe_code)]

mod content;
mod metadata;
mod pipeline;
mod steps;
mod trace;
mod turns;

pub use content::IncomingMessage;
pub use pipeline::{Delivered, Delivery, DeliveryError, Recipient};
pub use steps::{Origin, Step};
pub use trace::{ReturnPath, TraceError, TraceHeader};
