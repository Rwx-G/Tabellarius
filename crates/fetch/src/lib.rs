//! The one client for URLs that come from outside (layer L2, AD-14), and the
//! MTA-STS policies of the domains mail goes to (RFC 8461).
//!
//! # Where a request goes
//!
//! [`Fetcher::get`] takes a URL of HTTPS on port 443 whose host is a name. The
//! name is resolved through `dns` once, every address it has is checked, and
//! one that is refused refuses them all. Only that check makes a
//! [`PublicAddress`], and nothing else is dialed, so what the DNS says later
//! changes nothing. A redirect is refused, or followed as if its URL had been
//! given first. No feature and no setting lets another address through.
//!
//! The time, the header, the body and the redirects of a request are bounded,
//! and so are the requests at once (`FETCH_*` in
//! [`limits`](tabellarius_types::limits)): one that waits for its turn spends
//! none of its time. It says which server
//! software asks, without its version, and nothing more.
//!
//! # The policy of a domain
//!
//! [`Policies::of`] gives the policy in force for a domain, and
//! [`Found::decision`] what it says of a host. The policies are kept by the
//! caller, through [`KeptPolicies`]. One is fetched when its record names
//! another than the one kept, when that one has lived half of its time, and
//! when it is
//! [`MTA_STS_REFRESH_INTERVAL`](tabellarius_types::limits::MTA_STS_REFRESH_INTERVAL)
//! old.
//!
//! Whoever is on the path can hide the record or cut the fetch. So nothing but
//! a policy that was fetched and is valid takes the place of one in force,
//! which is applied until it expires. A fault of this server is no failure of
//! the domain, and [`Decision::Unknown`] is not [`Decision::NoPolicy`].
//!
//! # Limits
//!
//! - The record is not authenticated unless its zone is signed: a first
//!   lookup from which it is hidden finds no policy, and nothing tells.
//! - A policy that cannot be written is applied to those who asked for it
//!   together, and fetched again by the next one.

#![forbid(unsafe_code)]

mod address;
mod bounded;
mod client;
mod kept;
mod policy;
mod url;

#[cfg(test)]
mod tests;

pub use address::{PublicAddress, RefusedAddress};
pub use client::{FetchError, Fetcher, Redirects, Reply};
pub use kept::{
    Failure, FailureKind, Found, KeepError, Keeping, KeptPolicies, KeptPolicy, Policies,
};
pub use policy::{Decision, InvalidPolicy, MxPattern, Policy, PolicyId};
pub use url::RefusedUrl;
