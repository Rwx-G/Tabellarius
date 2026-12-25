/*
 * SPDX-FileCopyrightText: 2026 Romain G.
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! The resolver a [`MessageAuthenticator`] asks, which its caller gives.
//!
//! Written for the fork, in the place of the backends of `mail-auth`.

use super::{DnsEntry, QueryError, QueryResult, ResponseCode, to_a_label};
use crate::{DnsError, Error, Instant, MessageAuthenticator};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::Arc,
};

/// The type of the records a question is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    /// IPv4 addresses.
    A,
    /// IPv6 addresses.
    Aaaa,
    /// Mail exchanges.
    Mx,
    /// Names of an address.
    Ptr,
    /// Texts.
    Txt,
}

/// One record of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// An IPv4 address.
    A(Ipv4Addr),
    /// An IPv6 address.
    Aaaa(Ipv6Addr),
    /// A mail exchange.
    Mx {
        /// Lower values come first.
        preference: u16,
        /// Its name, in ASCII form.
        exchange: String,
    },
    /// The name of an address, in ASCII form.
    Ptr(String),
    /// A text, its character strings put together.
    Txt(Vec<u8>),
}

/// What a [`Resolver`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The records of the type asked for, at the end of any alias.
    Records {
        /// At least one.
        records: Vec<Record>,
        /// Until when a [`DnsCache`](crate::DnsCache) may keep them. `None`
        /// when the resolver does not say, and then none keeps them.
        expires: Option<Instant>,
    },
    /// There is none.
    Absent {
        /// Whether the name exists.
        code: ResponseCode,
        /// The seconds a [`DnsCache`](crate::DnsCache) may remember it.
        negative_ttl: Option<u32>,
    },
    /// The name asked cannot exist. What it comes from is wrong for good.
    InvalidName,
    /// No answer was had, or none that can be believed: signatures that do
    /// not hold belong here. The verifiers give `temperror`.
    Unavailable(String),
}

/// What [`Resolver::resolve`] returns.
pub type ResolverFuture<'x> = Pin<Box<dyn Future<Output = Answer> + Send + 'x>>;

/// Whoever looks names up for a [`MessageAuthenticator`].
pub trait Resolver: Send + Sync {
    /// Looks up the `record_type` records of `name`, a complete name in ASCII
    /// form.
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x>;
}

impl MessageAuthenticator {
    async fn query<T>(
        &self,
        name: &str,
        record_type: RecordType,
        read: impl Fn(Record) -> Option<T>,
    ) -> QueryResult<Vec<T>> {
        match self
            .resolver
            .resolve(to_a_label(name).as_ref(), record_type)
            .await
        {
            Answer::Records { records, expires } => Ok(DnsEntry {
                entry: records.into_iter().filter_map(read).collect(),
                expires,
            }),
            Answer::Absent { code, negative_ttl } => {
                Err(QueryError::NotFound { code, negative_ttl })
            }
            Answer::InvalidName => Err(QueryError::Other(Error::Parse)),
            Answer::Unavailable(reason) => {
                Err(QueryError::Other(Error::Dns(DnsError::Resolver(reason))))
            }
        }
    }

    pub(crate) async fn query_txt(&self, key: &str) -> QueryResult<Vec<Vec<u8>>> {
        self.query(key, RecordType::Txt, |record| match record {
            Record::Txt(text) => Some(text),
            _ => None,
        })
        .await
    }

    pub(crate) async fn query_mx(&self, key: &str) -> QueryResult<Vec<(u16, Box<str>)>> {
        self.query(key, RecordType::Mx, |record| match record {
            Record::Mx {
                preference,
                exchange,
            } => Some((preference, exchange.to_ascii_lowercase().into_boxed_str())),
            _ => None,
        })
        .await
    }

    pub(crate) async fn query_ipv4(&self, key: &str) -> QueryResult<Arc<[Ipv4Addr]>> {
        self.query(key, RecordType::A, |record| match record {
            Record::A(address) => Some(address),
            _ => None,
        })
        .await
        .map(DnsEntry::shared)
    }

    pub(crate) async fn query_ipv6(&self, key: &str) -> QueryResult<Arc<[Ipv6Addr]>> {
        self.query(key, RecordType::Aaaa, |record| match record {
            Record::Aaaa(address) => Some(address),
            _ => None,
        })
        .await
        .map(DnsEntry::shared)
    }

    pub(crate) async fn query_ptr(&self, addr: IpAddr) -> QueryResult<Arc<[Box<str>]>> {
        let zone = match addr {
            IpAddr::V4(_) => "in-addr.arpa.",
            IpAddr::V6(_) => "ip6.arpa.",
        };
        let key = format!("{}.{zone}", super::ToReverseName::to_reverse_name(&addr));
        self.query(&key, RecordType::Ptr, |record| match record {
            Record::Ptr(name) => Some(name.to_ascii_lowercase().into_boxed_str()),
            _ => None,
        })
        .await
        .map(DnsEntry::shared)
    }

    /// The `exists` mechanism asks for A records whatever the address of the
    /// client is (RFC 7208, section 5.7).
    pub(crate) async fn query_exists(&self, key: &str) -> crate::Result<bool> {
        match self.query_ipv4(key).await {
            Ok(found) => Ok(!found.entry.is_empty()),
            Err(QueryError::NotFound { .. }) => Ok(false),
            Err(QueryError::Other(error)) => Err(error),
        }
    }
}

impl<T> DnsEntry<Vec<T>> {
    fn shared(self) -> DnsEntry<Arc<[T]>> {
        DnsEntry {
            entry: self.entry.into(),
            expires: self.expires,
        }
    }
}
