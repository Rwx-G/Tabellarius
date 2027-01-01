//! Local delivery (AD-28): the one way a message gets into an account,
//! whoever hands it over, so that none skips a step it must take.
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
//!    itself is read (`mime`), with the text it is found by
//!    ([`tabellarius_search`]).
//! 4. The spam filter ([`tabellarius_spam`]) judges it, unless it is an import.
//!    The message keeps its memory meanwhile and gives its place among the
//!    readers back: a filter that waits for the network holds no other mail up.
//!    The filter may refuse it, else it says whether the copy goes to the Inbox
//!    or to Junk, with a record that explains why. The other steps of [`Step`]
//!    come here, each with the story that brings it.
//! 5. The bytes are written as a blob, sealed and synced.
//! 6. The op that names the blob is committed with the rows of the message in
//!    the full-text index, then the answer is given.
//!
//! Reading, sealing and syncing run on the blocking pool of the store. A
//! caller that drops its future stops the delivery between two steps: a
//! message is then in the account whole or not at all, and a blob nothing
//! names is collected.
//!
//! A message a session of the User puts in a Mailbox itself is not a delivery:
//! [`Delivery::append`] stores it as it is, where the User said, and runs none
//! of the steps of [`Step`]. It waits for the same turns, is read the same way
//! and is as durable once answered.
//!
//! [`Delivery::read_again`] reads a stored message once more, for whoever needs
//! what its row had no room for. It waits for the same turns, one at a time,
//! so mail waits for one reading more at most.
//!
//! # Mail that leaves
//!
//! Whom a User writes to becomes a Known correspondent of the account
//! ([`tabellarius_pim`]), whose mail the spam filter protects.
//! [`OutgoingMail::correspondents`] gives the ops for that, and
//! [`adds_correspondents`] says for which [`OutgoingOrigin`] there are any.
//!
//! [`Submissions::submit`] takes a message that is to leave, resolves its
//! recipients on one snapshot of the directory and makes it durable in one
//! commit of `queue.db`. Those of other servers wait there for whoever delivers
//! them ([`Outbound`](tabellarius_queue::Outbound)). Those of this server get
//! their copies from a record of that same commit, as below, even when there is
//! one account alone, so that a crash makes none twice. No server layer of the
//! spam filter judges them, for no stranger sent them.
//!
//! # Mail for several accounts
//!
//! [`Reception::receive`] is what a session calls for the mail it takes, and
//! the one place that chooses its way: a message for one account goes through
//! [`Delivery::deliver`], one for several is first made durable as a record of
//! `queue.db` ([`tabellarius_queue`]), so that the sender waits for one commit
//! and not for each account. It is judged before it is recorded, once for all
//! of them: nobody can refuse it afterwards. The record keeps what was found,
//! and each copy is filed by it. The intent [`FanOut`] starts in that commit, and
//! [`Reception::run`] makes the copies:
//!
//! - Each copy is a delivery like another: same bytes, same steps, same turns.
//!   [`FAN_OUTS_AT_ONCE`](tabellarius_types::limits::FAN_OUTS_AT_ONCE) records
//!   have a copy made at once, one each, so direct mail waits for so many
//!   copies at most before it has its turn.
//! - The commit that adds a copy records there that the flow was applied to
//!   the account, so a copy made before a stop is not made again.
//! - An account that takes no mail for now is tried again later, and the
//!   others get their copies meanwhile. The pause doubles after each try, up
//!   to [`FAN_OUT_RETRY_MAX`](tabellarius_types::limits::FAN_OUT_RETRY_MAX),
//!   and a server that starts tries at once. So it is for a copy that takes
//!   longer than
//!   [`FAN_OUT_COPY_TIME_MAX`](tabellarius_types::limits::FAN_OUT_COPY_TIME_MAX):
//!   it goes on with what it has in hand, and is found to be made once it
//!   ends. Until then no other copy begins for the same account, nor from the
//!   same body, so what hangs takes one place however often it is tried.
//! - An account that is closed or gone is an outcome of the record. When none
//!   takes mail already as the record is about to be made, there is no record:
//!   the message is refused as one for a single account is.
//! - While
//!   [`INBOUND_OPEN_RECORDS_MAX`](tabellarius_types::limits::INBOUND_OPEN_RECORDS_MAX)
//!   records are open, no other message for several accounts is taken, with an
//!   alert. Mail for one account needs no record and goes on.
//! - A record that lost its body stays open, with an alert, and so does one
//!   that waits for longer than
//!   [`INBOUND_WAIT_ALERT`](tabellarius_types::limits::INBOUND_WAIT_ALERT).
//!
//! # Copies of mail another server delivers
//!
//! [`Delivery::judge_copy`] says what would become of a [`ShadowCopy`], for the
//! Shadow mode. It writes nothing, and nothing here makes a delivery of one.
//!
//! Each error may be logged: none holds an address, a subject, a file name
//! or other text of a message. Those of the store may name an account, a
//! blob, an op or a file of the data directory, by the ids the server gave
//! them.

#![forbid(unsafe_code)]

// The helpers of the integration tests, which some tests of the modules use,
// name the crate.
#[cfg(test)]
extern crate self as tabellarius_delivery;

mod append;
mod causes;
mod content;
mod fan_out;
mod flows;
mod gauge;
mod holds;
mod large;
mod metadata;
mod outgoing;
mod pipeline;
mod read_again;
mod reception;
mod shadow;
mod silences;
mod steps;
mod submissions;
mod tasks;
mod trace;
mod tries;
mod turns;

pub use append::{AppendError, AppendTarget, AppendedBytes};
pub use content::{IncomingMessage, MayBeStored};
pub use fan_out::FanOut;
pub use outgoing::{OutgoingMail, OutgoingOrigin, adds_correspondents};
pub use pipeline::{
    Delivered, Delivery, DeliveryError, Judgements, LentMemory, ReadingTurn, Recipient, Refused,
    TakenMemory,
};
pub use read_again::read_message;
pub use reception::{Destination, Receipt, ReceiveError, ReceivedMail, Reception};
pub use shadow::{CopiedRecipient, JudgedCopy, ShadowCopy};
pub use steps::{Origin, Step};
pub use submissions::{RecipientRefusal, Submissions, SubmitError, SubmittedMail, WhenEnded};
pub use tabellarius_queue::{Source, TlsRequirement};
pub use trace::{ReturnPath, TraceError, TraceHeader};
