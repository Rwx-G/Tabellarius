/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
#![forbid(unsafe_code)]
// Signing and the caches of a call read the clock. The verifiers do not: they
// are given the time.
#![allow(clippy::disallowed_methods)]

pub(crate) use std::time::{Instant, SystemTime};

pub mod arc;
pub mod auth_results;
mod authenticator;
pub mod crypto;
pub mod dkim;
pub mod dmarc;
pub mod dns;
mod error;
pub mod headers;
mod heap;
pub mod iprev;
pub mod message;
pub mod mta_sts;
pub(crate) mod parse;
pub(crate) mod sampling;
pub(crate) mod scan;
pub mod signer;
pub mod spf;
pub mod stream;
#[cfg(test)]
mod testing;
pub(crate) mod utf8;

pub use arc::{ArcOutput, ArcResult};
pub use auth_results::{AuthenticationResults, ReceivedSpf};
pub use authenticator::{Limits, MessageAuthenticator};
pub use dkim::{DkimOutput, DkimResult};
pub use dmarc::{DmarcOutput, DmarcResult};
pub use dns::{
    DnsCache, DnssecStatus, IpLookupStrategy, Mx, Negative, NoCache, Parameters, RecordSet,
    ResolverCache, TxtRecord, TxtRecordKind,
};
pub use error::{DnsError, Error, Result};
pub use iprev::{IprevOutput, IprevResult};
pub use message::AuthenticatedMessage;
pub use spf::{SpfOutput, SpfResult};
