//! The SMTP server: the session of port 25 (FR-24, AD-15).
//!
//! [`serve`] speaks SMTP (RFC 5321) over any byte stream. What it needs from
//! the server is behind two traits: [`Site`] says what a recipient leads to,
//! and [`Deliver`] stores a message.
//!
//! # No relay
//!
//! A recipient is taken only when the directory leads it to one account that
//! is not closed ([`resolve`]). There is no setting to take another one, and
//! `VRFY` answers the same for every address. A peer that names more unknown
//! recipients than
//! [`SMTP_RECIPIENTS_REFUSED_MAX`](tabellarius_types::limits::SMTP_RECIPIENTS_REFUSED_MAX)
//! loses its session.
//!
//! # A message is acknowledged once stored
//!
//! `250` after the end of a message is the answer of [`Deliver::deliver`],
//! [`Outcome::Stored`], and nothing else. A fault of the server is a
//! temporary refusal, so the sender keeps the message. A panic ends the one
//! session it happens in.
//!
//! All the recipients of a message lead to one account. A recipient that
//! leads to another is asked for again (`452`), and one that leads to several
//! is refused for now: no reply says yet that some accounts have the message
//! and others have not.
//!
//! # Bytes
//!
//! Only CRLF ends a line, and a message with a bare CR or LF is refused
//! (`smtp-proto-tab`). The replies are the same whatever the reads the stream
//! comes in. The message is given as it came; the server adds one `Received`
//! header, in which the name the peer gave itself is one word of plain
//! letters.
//!
//! # Limits
//!
//! Every limit is one of [`tabellarius_types::limits`], with a name in
//! `SMTP_`. What is wrong with a message does not stop the reading, since its
//! rest would be taken for commands, but nothing more of it is kept; past
//! [`SMTP_EXCESS_BYTES_MAX`](tabellarius_types::limits::SMTP_EXCESS_BYTES_MAX)
//! the session is closed. A session that brings no message within
//! [`SMTP_SESSION_TIMEOUT`](tabellarius_types::limits::SMTP_SESSION_TIMEOUT)
//! is closed too, whatever it sends meanwhile. The text waits in the
//! [`Spool`](tabellarius_store::Spool) of the store.
//!
//! # Logs
//!
//! One line for each message whose reception started, once it is stored,
//! refused or given up, with its id and the name [`Site`] gives to the peer.
//! The line of a message that was stored has the name of the account too; no
//! other one says whom the message was for. A session whose code failed has a
//! line, and that is the one of its message.
//!
//! A fault of the spool has a line of its own, with the error and the id of
//! the message: when the text cannot be kept any more, before the line of the
//! refusal, and when a file cannot be removed.

#![forbid(unsafe_code)]

// The helpers of the integration tests, which some tests of the modules use,
// name the crate.
#[cfg(test)]
extern crate self as tabellarius_smtp;

mod connection;
mod extension;
mod incoming;
mod reply;
mod server;
mod session;
mod trace;

#[cfg(test)]
#[path = "../tests/scratch/mod.rs"]
#[expect(dead_code, reason = "the integration tests use the rest")]
mod scratch;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
#[expect(dead_code, reason = "the integration tests use the rest")]
mod support;

pub use connection::serve;
pub use server::{
    Deliver, Envelope, Event, Message, Notify, OriginalRecipient, Outcome, Recipient, Returned,
    Server, Site, postmaster_domain, resolve,
};
