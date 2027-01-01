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
//! 443 serve. [`GuardedRoutes`] is what stands before whatever a browser does
//! with a session, and [`Pages`] the pages it does it from. [`UnsubscribeLinks`]
//! answers the links of List mail, which need none.

#![forbid(unsafe_code)]

mod connection;
mod guard;
mod mta_sts;
mod pages;
mod problem;
mod stall;
mod unsubscribe;
mod web;

pub use connection::{
    AnswerTime, ConnectionError, ConnectionLimits, Served, serve_connection, serve_long_answers,
};
pub use guard::{
    FindSession, GuardedRoute, GuardedRouter, GuardedRoutes, REQUEST_HEADER, REQUEST_HEADER_VALUE,
    RouteClass,
};
pub use mta_sts::{MtaStsPolicies, MtaStsPolicy};
pub use pages::{NONCE_PLACE, PageFile, Pages};
pub use problem::{problem, problem_with};
pub use unsubscribe::{UnsubscribeLinks, UnsubscribeSite};
pub use web::{SecureWeb, plain_web};
