//! The HTTP server core of Tabellarius (layer L3): one HTTP/1.1 connection
//! served over any stream, within limits, until its peer leaves or the
//! server says goodbye. The caller accepts the connection, authenticates
//! what the transport tells about the peer and chooses the router; this
//! crate opens no listener.
//!
//! Every limit of AD-15 for the connection is a field of
//! [`ConnectionLimits`], which the caller fills from
//! `tabellarius_types::limits`:
//!
//! - the bytes and the number of the request headers, and the time the peer
//!   has to send them, which also bounds an idle kept-alive connection;
//! - the bytes of the request body, whatever way the handler reads it;
//! - the time a request may take, from its headers to its response;
//! - the time the peer may leave a written response unread.
//!
//! An error the crate answers itself is a problem document ([`problem`]).
//!
//! [`plain_web`] and [`SecureWeb`] are what the listeners of ports 80 and
//! 443 serve.

#![forbid(unsafe_code)]

mod connection;
mod mta_sts;
mod problem;
mod stall;
mod web;

pub use connection::{
    AnswerTime, ConnectionError, ConnectionLimits, serve_connection, serve_long_answers,
};
pub use mta_sts::{MtaStsPolicies, MtaStsPolicy};
pub use problem::{problem, problem_with};
pub use web::{SecureWeb, plain_web};
