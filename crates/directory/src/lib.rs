//! The directory of Tabellarius (layer L2, AD-4): the Hosted domains with
//! their client host names, what an address in them leads to, and the one
//! set of the names of the server (AD-16).
//!
//! # Reading
//!
//! [`Directory::load`] reads the tables once, before any service starts.
//! From then on a reader takes the [`Snapshot`] in use, which never changes:
//! what it finds in one is from before or from after a change, whole. A
//! holder of [`Directory::hosts`] is told of each new host set.
//!
//! # Changing
//!
//! A change commits its op with its audit entry in one batch, then publishes
//! the snapshot and the host set, in the order of the commits. What it is
//! refused for (a domain hosted already, one still used) is decided in the
//! `prepare` of the op, which the writer runs one at a time: two changes
//! made at once cannot both win.
//!
//! # Uses of a domain
//!
//! A domain is removed only once nothing uses it. A crate whose rows name a
//! domain gives the binary a [`UsageHook`] reading them, so this crate
//! depends on none of its users.
//!
//! # Names of the server itself
//!
//! A name serves one thing. A domain is refused when a name derived from it
//! is one of the server itself, as is such a client host name. The mail host
//! can become one of them later, since the bootstrap file is changed while
//! the server is stopped: the server starts nevertheless, the name keeps
//! what it serves for the server, and the log says what it does no longer.

#![forbid(unsafe_code)]

mod ops;
mod service;
mod snapshot;

#[cfg(test)]
mod tests;

pub use ops::{DirectoryError, DirectoryFamily, DirectoryOp, Refusal, UsageHook, Uses};
pub use service::{ChangeError, Directory, LoadError, RowProblem};
pub use snapshot::{RESERVED_LOCAL_PARTS, Resolution, Snapshot};
