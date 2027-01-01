//! The SMTP server: the session of port 25 (FR-24, AD-15), that of submission
//! (FR-47, FR-48), and the delivery of mail to other servers ([`outbound`]).
//!
//! The first two are one session, whose rules are those of its port and a type: no
//! session of port 25 has a place for who signed in, nor one of submission
//! a way to take mail from a stranger.
//!
//! # Submission
//!
//! [`serve_submission`] takes mail from Sending identities, over TLS alone.
//! What it needs is in [`SubmissionSite`]. An identity sends as the addresses it
//! has, in `MAIL` and in `From`, and to as many recipients as its limits say:
//! they are looked at before the message is sent, and taken by who stores it. A
//! recipient on the Suppression list of its identity is refused, and the others
//! proceed.
//! [`SubmittedText`] is the message with its header written again: without blind
//! recipients and without the address of the client, which no header, reply or
//! line of the logs has. An access that is over ends its session at once, but for
//! a message that is being stored, which has its answer.
//!
//! The rest of this page is about port 25; what it says of bytes, of limits and
//! of a panic holds for both.
//!
//! [`serve`] speaks SMTP (RFC 5321) over any byte stream, in plaintext and,
//! after `STARTTLS`, over TLS. What it needs from the server is in
//! [`Server`]: [`Site`] says what a recipient leads to, [`Deliver`] stores a
//! message, and `tabellarius-tls` makes the handshake.
//!
//! What a listener has to do is in the documentation of [`serve`].
//!
//! # No relay
//!
//! A recipient is taken only when the directory leads it to an account that
//! is not closed ([`resolve`]). There is no setting to take another one, and
//! `VRFY` answers the same for every address. A peer that names more recipients
//! that are refused than
//! [`SMTP_RECIPIENTS_REFUSED_MAX`](tabellarius_types::limits::SMTP_RECIPIENTS_REFUSED_MAX)
//! loses its session, but for a Trusted relay, whose count starts again with
//! each message stored. [`Guesses`] counts the unknown ones over all the
//! sessions of an address: past a limit, the refusal of each further one
//! waits, and nothing else does.
//!
//! # A message is acknowledged once stored
//!
//! `250` after the end of a message is the answer of [`Deliver::deliver`],
//! [`Outcome::Stored`], and nothing else. A fault of the server is a
//! temporary refusal, so the sender keeps the message. A panic ends the one
//! session it happens in.
//!
//! The recipients of a message may lead to several accounts, and an Alias to
//! all of its own that are not closed. SMTP has one reply for all of them:
//! `250` once each will have its copy unless it is closed first, and a refusal
//! when none takes mail any more ([`Deliver`]). A recipient past
//! [`SMTP_RECIPIENTS_MAX`](tabellarius_types::limits::SMTP_RECIPIENTS_MAX) is
//! asked for again (`452`), and the others are served.
//!
//! # TLS
//!
//! `STARTTLS` is offered while there is a certificate for the mail host, asked
//! at each `EHLO`; without one, and for a peer that does not use it, mail
//! comes in plaintext, and its `Received` header says so. The session after
//! the handshake is a new one: of what was said before it, only what limits
//! the peer is left. No byte sent in plaintext after `STARTTLS` is ever a
//! command: what is found before the reply closes the connection, and what a
//! socket did not show by then goes to the handshake, which fails on it. A
//! handshake that fails ends the connection.
//!
//! # What the client is
//!
//! The first recipient that leads to an account has the site look the client up
//! ([`Site::check_client`]). A client on a list that refuses alone is refused
//! there, with the name of the list; the reply waits for these lists
//! [`SMTP_LISTING_WAIT_MAX`](tabellarius_types::limits::SMTP_LISTING_WAIT_MAX) at
//! most, once for a client. An answer that comes later is for who judges the
//! message. What is asked about a client serves the messages it sends in the
//! session, however many. Reserved addresses are taken whatever the lists say,
//! and nothing is
//! refused so behind a Trusted relay.
//!
//! The greeting of a peer the site can judge waits
//! [`SMTP_GREETING_WAIT`](tabellarius_types::limits::SMTP_GREETING_WAIT): one that
//! talks before it is told apart, and answered as any other. Neither wait is made
//! with more than
//! [`SMTP_WAITING_CONNECTIONS_MAX`](tabellarius_types::limits::SMTP_WAITING_CONNECTIONS_MAX)
//! sessions open.
//!
//! # Trusted relays
//!
//! `XCLIENT` and `XFORWARD` are offered to a peer that
//! [`TrustedRelays`](tabellarius_types::peer::TrustedRelays) lists, and to
//! nobody else. The client of an `XCLIENT` holds until the next one, or until
//! `STARTTLS`; that of the `XFORWARD` commands before a message, for this
//! message in place of the other. [`Envelope::peer`] has the relay and its
//! client; the limits, the logs and the `Received` header go by the relay. It
//! has no other right than to be believed about its client.
//!
//! # Copies for the Shadow mode
//!
//! A recipient whose domain has the
//! [mark](tabellarius_types::shadow::COPY_SUFFIX) of a copy is taken from a peer
//! [`Site::takes_copies`] names, whatever the address leads to, and refused from
//! any other. No wait, no list and no count of guesses is about it. A
//! transaction is of copies or of mail: a recipient of the other kind is asked
//! for again (`452`). A copy goes to [`Deliver::judge`] as a [`ShadowCopy`],
//! which [`Deliver::deliver`] does not take. It is answered `250` once it was
//! judged, whatever was found.
//!
//! # Bounces
//!
//! A recipient in a Hosted domain whose local part has the structure of a
//! [`BounceToken`](tabellarius_types::bounce::BounceToken) is the return path of a
//! message this server sent, or a forged one. The directory is not asked, nor are
//! the lists, and the spam filter does not see the message. One that was forged
//! is refused as any address there is not, without a read of a database, and
//! counted with the guesses. It is alone in its transaction: another recipient is
//! asked for again (`452`). The start of the message is read, the rest is dropped,
//! and nothing of it is stored but what it reports ([`TakeBounces`]). Nobody ever
//! answers it.
//!
//! # Unsubscribes
//!
//! A recipient in a Hosted domain that has the structure of an
//! [`UnsubscribeToken`](tabellarius_types::unsubscribe::UnsubscribeToken) is the
//! address that a copy of List mail has for its recipient, and is taken or refused
//! as that of a bounce is. An account `u` with any other tag gets its mail. The
//! message is read and dropped: whoever sent it and whatever it says, its end
//! unsubscribes that recipient ([`TakeUnsubscribes`]). `RCPT` alone changes
//! nothing.
//!
//! # Bytes
//!
//! Only CRLF ends a line. A bare CR or LF, in a command or in a message, gets
//! its refusal and closes the connection at once, as does a `BDAT` nobody can
//! read: servers disagree on where such a line or message ends, so what
//! follows could be a message for one and commands for another. The replies
//! are the same whatever the reads the stream comes in. The message is given
//! as it came; the server adds one `Received` header, in which the name the
//! peer gave itself is one word of plain letters.
//!
//! # Limits
//!
//! Every limit is one of [`tabellarius_types::limits`], with a name in
//! `SMTP_`, and has its own [`Event`]. A message that is too large, or has a
//! line too long, does not stop the reading, since its rest would be taken for
//! commands, but nothing more of it is kept; past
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
//! The line of a message that was stored for one account has the name of that
//! account too; no other one says whom the message was for. A session whose
//! code failed has a line, and that is the one of its message. A session
//! dropped while its message is with the delivery leaves that line to it
//! ([`Deliver`]).
//!
//! A fault of the spool has a line of its own, with the error and the id of
//! the message: when the text cannot be kept any more, before the line of the
//! refusal, and when a file cannot be removed. So has a TLS handshake that
//! fails for the settings or the certificate of the server; one that fails
//! otherwise has none, nor has a peer that guesses recipients.

#![forbid(unsafe_code)]

// The helpers of the integration tests, which some tests of the modules use,
// name the crate.
#[cfg(test)]
extern crate self as tabellarius_smtp;

mod bounces;
mod connection;
mod extension;
mod guesses;
mod inbound;
mod incoming;
pub mod outbound;
mod reply;
mod server;
mod session;
mod submission;
mod trace;
mod unsubscribes;

#[cfg(test)]
#[path = "../tests/scratch/mod.rs"]
#[expect(dead_code, reason = "the integration tests use the rest")]
mod scratch;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
#[expect(dead_code, reason = "the integration tests use the rest")]
mod support;

pub use bounces::{
    BounceMail, BounceOutcome, BounceRefusal, BounceTaken, Bounced, Bounces, TakeBounces,
};
pub use connection::TURNED_AWAY;
pub use guesses::Guesses;
pub use inbound::serve;
pub use server::{
    CopiedRecipient, CopyOutcome, Deliver, Envelope, Event, Message, Notify, OpenSessions,
    OriginalRecipient, Outcome, Recipient, RefusedRecipients, Returned, Server, ShadowCopy, Site,
    postmaster_domain, resolve,
};
pub use submission::{
    AccessEnd, Submission, SubmissionAccess, SubmissionClient, SubmissionCredential,
    SubmissionEvent, SubmissionRefusal, SubmissionServer, SubmissionSite, SubmissionStart,
    Submitted, SubmittedReader, SubmittedText, SuppressionUnread, serve_submission,
};
pub use unsubscribes::{MailedUnsubscribes, TakeUnsubscribes};
