//! The IMAP server: the session of ports 143 and 993, up to the sign-in and
//! what follows it without a mailbox (FR-15, AD-24).
//!
//! [`serve_plaintext`] speaks IMAP4rev1 (RFC 3501) over a connection in
//! plaintext, up to `STARTTLS`, and gives the stream back; [`serve`] speaks it
//! over the stream a handshake gave. This crate makes no handshake: whoever
//! calls [`serve`] did, through [`Visit::encrypt`], which bounds it.
//!
//! What the sessions need from the server is in [`Server`], where [`Site`]
//! counts what happens. [`SignIn`] says whose a credential is, and [`serve`]
//! alone is given one: a connection in plaintext has nobody to ask.
//!
//! # Credentials
//!
//! In plaintext, `LOGIN` and `AUTHENTICATE` are refused before the peer is
//! told to send anything more, and nothing they hold is read. Over TLS, every
//! failed sign-in gets the same answer. A server that cannot tell whether a
//! password is right says so instead, and does not count a failure.
//!
//! This crate reads both commands itself, in buffers wiped when they are
//! dropped or outgrown: the codec, which reads the others, would leave copies
//! behind. What the TLS session deciphered is out of its reach.
//!
//! # How long a sign-in lasts
//!
//! [`SignedIn::until`] says when a session has to end because what it was
//! opened with was taken back. The peer is then told and no command starts
//! any more, those already sent included. A peer that reads nothing is cut
//! after [`IMAP_LINGER`](tabellarius_types::limits::IMAP_LINGER).
//!
//! # Where a command ends
//!
//! Only CRLF ends a line ([`wire::CommandReceiver`]). A bare CR or LF, and a
//! command too long whose peer does not wait, close the session: what follows
//! could be taken for commands. The answers are the same whatever the reads
//! the stream comes in.
//!
//! # Limits
//!
//! Every limit is one of [`tabellarius_types::limits`], with a name in
//! `IMAP_`. The caller holds those on connections, and this crate the others.
//!
//! # Logs
//!
//! One line at the end of a session whose peer signed in names the account by
//! its pseudonym, and the client as it named itself. No command is logged.

#![forbid(unsafe_code)]

mod capability;
mod command;
mod connection;
mod credential;
mod receiver;
mod scanner;
mod server;
mod session;

pub use capability::{Capability, Stage};
pub use connection::{TURNED_AWAY, Visit, serve, serve_plaintext};
pub use credential::Credential;
pub use server::{Event, Server, SignIn, SignInFailure, SignedIn, SigningIn, Site, Until};

/// Cuts a stream into commands and reads them, without a session: what the
/// fuzz targets look at.
pub mod wire {
    pub use crate::command::{Asked, Command};
    pub use crate::credential::{Authenticate, SignInAttempt};
    pub use crate::receiver::{CommandBytes, CommandReceiver, Received};
}
