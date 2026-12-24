//! The IMAP server: the session of ports 143 and 993, its sign-in, and the
//! Mailboxes of an account (FR-15, AD-24).
//!
//! [`serve_plaintext`] speaks IMAP4rev1 (RFC 3501) over a connection in
//! plaintext, up to `STARTTLS`, and gives the stream back; [`serve`] speaks it
//! over the stream a handshake gave, and IMAP4rev2 (RFC 9051) with a client
//! that enables it. This crate makes no handshake: whoever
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
//! # The selected Mailbox
//!
//! A session holds the UIDs of the Mailbox it selected, and nothing else of
//! its messages. What others change there is read from the store by its
//! MODSEQ and told between two commands, before the answer to the last one.
//!
//! A client that uses CONDSTORE or QRESYNC (RFC 7162) keeps the MODSEQ it was
//! told everything up to, and never asks again for what is below. So a session
//! knows how far its client was told, the removals a command holds back
//! included, and says so again whenever the client could take a higher one from
//! the messages it was given.
//!
//! In `IDLE` a session holds the UIDs and a subscription to the commits of the
//! account, and reads the store only after one.
//!
//! # Reading messages
//!
//! `FETCH` gives a message a write at a time. Between two writes a session has
//! its place in the message, and neither a file, a connection to the database
//! nor a byte of it: a client may take its time. What reads the next write is
//! counted among all the sessions
//! ([`IMAP_READS_BYTES`](tabellarius_types::limits::IMAP_READS_BYTES)).
//!
//! The parts of a message are those its row has. When the row had no room for
//! all of them, the message is read whole again, under a turn of the
//! deliveries.
//!
//! A client that has a part of an answer takes what comes next for the rest of
//! it, so a session that ends there says nothing.
//!
//! # Searching
//!
//! `SEARCH` has the crate `tabellarius_search` find the messages, among all
//! those of the Mailbox, and gives those the session shows: its client knows
//! no other. What was found is a bit for each message shown until it is told,
//! and as long as it is saved for `$` (RFC 5182).
//!
//! `SORT` and `THREAD` (RFC 5256) are the same search, whose result has an order:
//! it is four bytes for each message found, in the room of the long commands.
//! What is one Conversation there is one in the store.
//!
//! Before it waits for the others that search, a session sends the answers it
//! has. It then holds at most the places of its own long command, which no
//! search waits for: so nobody who waits here is waited for in turn. What it
//! waits for is taken in one order, that of [`Search`], and given back before
//! the first byte of the answer.
//!
//! [`Search`]: tabellarius_search::Search
//!
//! # Changing messages
//!
//! `STORE`, `MOVE` and `EXPUNGE` commit a slice of the messages at a time, and
//! `COPY` all of them at once. What their ops hold is counted among all the
//! sessions
//! ([`IMAP_CHANGES_BYTES`](tabellarius_types::limits::IMAP_CHANGES_BYTES)).
//! Between two slices a session looks whether it is to end.
//!
//! The message of an `APPEND` goes to the spool as it comes. Whether it may
//! come is answered before a client that waits sends it; what one sends
//! without waiting is read and dropped when it is refused.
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

mod append;
mod arrangement;
mod capability;
mod command;
mod connection;
mod credential;
mod fetch;
mod mail_command;
mod marks;
mod message_change;
mod name;
mod number_set;
mod outline;
mod pattern;
mod receiver;
mod response;
mod resync;
mod scanner;
mod search;
mod section;
mod server;
mod session;
mod structure;
mod threads;
mod view;
mod whole;

pub use capability::{Capability, Stage};
pub use connection::{TURNED_AWAY, Visit, serve, serve_plaintext};
pub use credential::Credential;
pub use server::{Event, Server, SignIn, SignInFailure, SignedIn, SigningIn, Site, Until};

/// Cuts a stream into commands, reads them and gives parts of messages, without
/// a session: what the fuzz targets look at.
pub mod wire {
    pub use crate::arrangement::{Arrange, Order};
    pub use crate::command::{Asked, Command};
    pub use crate::credential::{Authenticate, SignInAttempt};
    pub use crate::fetch::{BodyForm, BodyItem, Fetch, FetchItem, Section, SectionText};
    pub use crate::mail_command::{List, MailCommand, STATUS_ITEMS, UsedFor};
    pub use crate::message_change::{Flags, StoreFlags, TooManyFlags, Transfer};
    pub use crate::name::NameForm;
    pub use crate::number_set::{NumberSet, TooManyRanges};
    pub use crate::pattern::{Cost, Pattern};
    pub use crate::receiver::{CommandBytes, CommandReceiver, Received};
    pub use crate::resync::{Parameters, Resync, Sample};
    pub use crate::search::{Refused, Returns, Search, SearchKey};
    pub use crate::whole::{SectionBytes, describe, description, section};
}
