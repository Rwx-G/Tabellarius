/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use crate::dns::Resolver;
use std::{sync::Arc, time::Duration};

pub(crate) const DEFAULT_MAX_NEGATIVE_TTL: Duration = Duration::from_secs(3600);

/// What bounds the work one message or one record may cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The terms of one SPF evaluation that ask the DNS. One more is a
    /// `permerror`, as RFC 7208, section 4.6.4, asks with 10.
    pub spf_lookups: u32,
    /// The lookups of one SPF evaluation that may find nothing. One more is a
    /// `permerror`, as RFC 7208, section 4.6.4, asks with 2.
    pub spf_void_lookups: u32,
    /// The mail exchanges of one `mx` mechanism. One more is a `permerror`,
    /// as RFC 7208, section 4.6.4, asks with 10.
    pub spf_mx_names: usize,
    /// The names of an address SPF looks at. RFC 7208, section 4.6.4, asks
    /// for 10.
    pub spf_ptr_names: usize,
    /// The sets of one ARC chain. A longer one fails, as RFC 8617, section
    /// 4.2.1, asks with 50.
    pub arc_sets: usize,
    /// The bytes of the header the signatures of one message cover, summed,
    /// and again those its ARC chain covers. What would need more is not
    /// checked, which is a `temperror`.
    pub signed_header_bytes: usize,
}

/// Entry point for every verifier and DNS lookup in this crate.
///
/// A `MessageAuthenticator` wraps a [`Resolver`] and exposes the verifiers
/// (`verify_dkim`, `verify_arc`, `verify_spf`, `verify_dmarc`,
/// [`verify_iprev`](Self::verify_iprev)) together with the DNS lookup helpers
/// used by them. Cloning is cheap: clones share the underlying resolver.
///
/// # Example
///
/// ```rust,no_run
/// use mail_auth_tab::{
///     AuthenticatedMessage, DkimResult, Limits, MessageAuthenticator, dns::Resolver,
/// };
/// use std::sync::Arc;
///
/// # async fn run(resolver: Arc<dyn Resolver>, now: u64, limits: Limits, raw_message: &[u8]) {
/// let authenticator = MessageAuthenticator::new(resolver, now, limits);
/// let message = AuthenticatedMessage::parse(raw_message).unwrap();
/// let results = authenticator.verify_dkim(&message).await;
/// assert!(results.iter().all(|r| r.result() == &DkimResult::Pass));
/// # }
/// ```
#[derive(Clone)]
pub struct MessageAuthenticator {
    pub(crate) resolver: Arc<dyn Resolver>,
    pub(crate) now: u64,
    pub(crate) limits: Limits,
    pub(crate) max_negative_ttl: Duration,
}

impl MessageAuthenticator {
    /// An authenticator that asks `resolver`, and judges what expires at
    /// `now`, in seconds of the Unix epoch.
    pub fn new(resolver: Arc<dyn Resolver>, now: u64, limits: Limits) -> Self {
        Self {
            resolver,
            now,
            limits,
            max_negative_ttl: DEFAULT_MAX_NEGATIVE_TTL,
        }
    }

    /// Sets the longest time a negative answer (`NXDOMAIN` or NODATA) is
    /// kept in the DNS caches.
    pub fn with_max_negative_ttl(mut self, ttl: Duration) -> Self {
        self.max_negative_ttl = ttl;
        self
    }
}

#[cfg(test)]
pub(crate) mod test {
    use super::{Limits, MessageAuthenticator};
    use crate::dns::{Answer, RecordType, Resolver, ResolverFuture};
    use std::{sync::Arc, time::SystemTime};

    struct NoResolver;

    impl Resolver for NoResolver {
        fn resolve<'x>(&'x self, _: &'x str, _: RecordType) -> ResolverFuture<'x> {
            Box::pin(async { Answer::Unavailable("the tests give records in a cache".to_owned()) })
        }
    }

    /// The tests of this crate find their records in a cache.
    pub(crate) fn authenticator() -> MessageAuthenticator {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let limits = Limits {
            spf_lookups: 10,
            spf_void_lookups: 2,
            spf_mx_names: 10,
            spf_ptr_names: 10,
            arc_sets: 50,
            signed_header_bytes: usize::MAX,
        };
        MessageAuthenticator::new(Arc::new(NoResolver), now, limits)
    }
}
