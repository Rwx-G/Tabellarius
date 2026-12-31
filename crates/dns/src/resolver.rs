//! The one place a resolver is built.

use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::dnssec::DnssecDnsHandle;
use hickory_resolver::net::xfer::FirstAnswer;
use hickory_resolver::net::{DnsError, DnsHandle, NetError, RetryDnsHandle};
use hickory_resolver::proto::dnssec::TrustAnchors;
use hickory_resolver::proto::op::{DnsRequestOptions, Message, Query};
use hickory_resolver::proto::rr::Name;
use hickory_resolver::proto::serialize::txt::trust_anchor::{Entry, Parser};
use hickory_resolver::{NameServerPool, PoolContext, Resolver, TlsConfig};
use tabellarius_types::limits::{
    DNS_AUTHORITATIVE_TIMEOUT, DNS_CACHED_QUESTIONS_MAX, DNS_UDP_ANSWER_MAX_BYTES,
};

use crate::short::ShortAnswers;

/// A resolver that takes no long answer.
pub(crate) type ShortResolver = Resolver<ShortAnswers>;

/// The most the C library takes from the `timeout` option, in seconds.
const RESOLV_CONF_TIMEOUT_MAX: u8 = 30;

/// The most the C library takes from the `attempts` option.
const RESOLV_CONF_ATTEMPTS_MAX: u8 = 5;

/// Why a trust anchor file cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum TrustAnchorError {
    /// The file cannot be read.
    #[error("cannot read the trust anchor file {path}")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The error of the read.
        source: std::io::Error,
    },
    /// The file holds something else than DNSKEY records.
    #[error("the trust anchor file {path} is not a list of DNSKEY records: {reason}")]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What the parser found.
        reason: String,
    },
    /// The keys are of several zones, or there is none.
    #[error("the trust anchor file {path} must hold the keys of one zone")]
    NotOneZone {
        /// The file.
        path: PathBuf,
    },
}

/// The keys validation starts from, and their zone.
#[derive(Clone)]
pub struct TrustAnchor {
    zone: Name,
    /// `None` for the keys of the root zone `hickory-resolver` carries.
    keys: Option<Arc<TrustAnchors>>,
}

impl TrustAnchor {
    /// The keys of the root zone.
    pub fn root() -> Self {
        Self {
            zone: Name::root(),
            keys: None,
        }
    }

    /// The keys of one zone, read from the DNSKEY records of the file at
    /// `path`, for a zone tree of one's own. Below the root the file must hold
    /// every key of the zone: for a key it lacks, `hickory-resolver` asks the
    /// parent zone for a DS record.
    pub fn read(path: &Path) -> Result<Self, TrustAnchorError> {
        let text =
            std::fs::read_to_string(path).map_err(|source| TrustAnchorError::Unreadable {
                path: path.to_owned(),
                source,
            })?;
        let malformed = |reason: String| TrustAnchorError::Malformed {
            path: path.to_owned(),
            reason,
        };
        let entries = Parser::new(text)
            .parse()
            .map_err(|error| malformed(error.to_string()))?;
        let mut zone: Option<Name> = None;
        let mut keys = TrustAnchors::empty();
        for entry in &entries {
            // The enum is open to other kinds of anchors.
            let Entry::DNSKEY(record) = entry else {
                return Err(malformed("an entry of another kind".to_owned()));
            };
            let mut owner = record.name().clone();
            owner.set_fqdn(true);
            if zone.get_or_insert_with(|| owner.clone()) != &owner {
                return Err(TrustAnchorError::NotOneZone {
                    path: path.to_owned(),
                });
            }
            keys.insert_with_name(record.data().public_key(), (&owner).into());
        }
        let zone = zone.ok_or_else(|| TrustAnchorError::NotOneZone {
            path: path.to_owned(),
        })?;
        Ok(Self {
            zone,
            keys: Some(Arc::new(keys)),
        })
    }

    /// The zone whose keys these are.
    pub(crate) fn zone(&self) -> &Name {
        &self.zone
    }
}

/// What a `resolv.conf` says that the resolver uses.
pub(crate) struct Host {
    pub(crate) config: ResolverConfig,
    pub(crate) options: ResolverOpts,
    /// The lines it cannot use, each with why.
    pub(crate) dropped: Vec<String>,
}

impl Host {
    /// Reads the `resolv.conf` text `text`, as the C library does: a line
    /// that says nothing usable takes no other with it. `hickory-resolver`
    /// refuses the whole file for a search domain that is no name, drops the
    /// scope of an address, and takes a timeout of zero for no time at all.
    ///
    /// `search`, `domain` and `sortlist` are left out, for every name looked
    /// up is complete, and so are the options but `timeout` and `attempts`.
    pub(crate) fn read(text: &[u8]) -> Self {
        let mut servers = Vec::new();
        let mut options = ResolverOpts::default();
        let mut dropped = Vec::new();
        for line in String::from_utf8_lossy(text).lines() {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("nameserver") => {
                    let address = words.next().unwrap_or_default();
                    match address.parse::<IpAddr>() {
                        Ok(address) => servers.push(NameServerConfig::udp_and_tcp(address)),
                        Err(_) if is_scoped(address) => dropped.push(format!(
                            "nameserver {address} is not used: the scope of an address cannot be kept"
                        )),
                        Err(_) => {
                            dropped.push(format!("nameserver {address:?} is not an address"));
                        }
                    }
                }
                Some("options") => {
                    for option in words {
                        let Some((name, value)) = option.split_once(':') else {
                            continue;
                        };
                        let number = value.parse::<u8>();
                        match (name, number) {
                            ("timeout", Ok(seconds)) => {
                                let seconds = seconds.clamp(1, RESOLV_CONF_TIMEOUT_MAX);
                                options.timeout = Duration::from_secs(u64::from(seconds));
                            }
                            ("attempts", Ok(attempts)) => {
                                let attempts = attempts.clamp(1, RESOLV_CONF_ATTEMPTS_MAX);
                                options.attempts = usize::from(attempts);
                            }
                            ("timeout" | "attempts", Err(_)) => {
                                dropped.push(format!("option {option:?} is not a number"));
                            }
                            _ => {}
                        }
                    }
                }
                Some("search" | "domain" | "sortlist") | None => {}
                Some(word) if word.starts_with(['#', ';']) => {}
                Some(word) => dropped.push(format!("{word:?} is not a known keyword")),
            }
        }
        options.cache_size = DNS_CACHED_QUESTIONS_MAX as u64;
        // Signatures come only when EDNS asks for them, whatever the options of
        // the host say.
        options.edns0 = true;
        // `/etc/hosts` is not DNS: nothing in it is signed.
        options.use_hosts_file = ResolveHosts::Never;
        Self {
            config: ResolverConfig::from_parts(None, Vec::new(), servers),
            options,
            dropped,
        }
    }
}

/// Whether `address` is an IPv6 address with a scope.
fn is_scoped(address: &str) -> bool {
    address
        .split_once('%')
        .is_some_and(|(address, _)| address.parse::<Ipv6Addr>().is_ok())
}

/// A resolver asking the nameserver at `address` for what it holds itself,
/// which remembers nothing.
pub(crate) fn authoritative(address: IpAddr) -> Result<ShortResolver, NetError> {
    let mut options = ResolverOpts::default();
    options.timeout = DNS_AUTHORITATIVE_TIMEOUT;
    options.attempts = 1;
    options.cache_size = 0;
    options.edns0 = true;
    options.use_hosts_file = ResolveHosts::Never;
    options.recursion_desired = false;
    let servers = vec![NameServerConfig::udp_and_tcp(address)];
    build(
        ResolverConfig::from_parts(None, Vec::new(), servers),
        options,
        None,
    )
}

/// A resolver asking the nameservers of `config`, which validates from
/// `anchor` when one is given. `config` and `options` are all that the root
/// anchor needs, so `mail-auth` can build the same one.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place the resolver is built (AD-29)"
)]
pub(crate) fn build(
    config: ResolverConfig,
    mut options: ResolverOpts,
    anchor: Option<&TrustAnchor>,
) -> Result<ShortResolver, NetError> {
    options.validate = anchor.is_some();
    options.edns_payload_len = DNS_UDP_ANSWER_MAX_BYTES;
    let builder =
        Resolver::builder_with_config(config, ShortAnswers::default()).with_options(options);
    // `ResolverOpts::trust_anchor` names a file too, but the resolver reads
    // it only to turn validation on, and keeps the root keys.
    match anchor.and_then(|anchor| anchor.keys.clone()) {
        Some(keys) => builder.with_trust_anchor(keys).build(),
        None => builder.build(),
    }
}

/// The response to `question`, and whether the validator refuses it for its
/// proof. The resolver of [`build`] has the same validator, but says only that
/// such an answer is bogus, and drops signatures along a chain of aliases.
#[expect(
    clippy::disallowed_methods,
    reason = "the same nameservers and keys as the resolver built above (AD-29)"
)]
pub(crate) async fn validated(
    config: ResolverConfig,
    mut options: ResolverOpts,
    anchor: &TrustAnchor,
    question: Query,
) -> Result<(Message, bool), NetError> {
    options.edns_payload_len = DNS_UDP_ANSWER_MAX_BYTES;
    let mut request = DnsRequestOptions::default();
    request.use_edns = true;
    request.edns_payload_len = options.edns_payload_len;
    request.edns_set_dnssec_ok = true;
    request.recursion_desired = options.recursion_desired;
    let attempts = options.attempts;
    let context = Arc::new(PoolContext::new(options, TlsConfig::new()?));
    let pool = NameServerPool::from_config(config.name_servers, context, ShortAnswers::default());
    let validator = DnssecDnsHandle::with_trust_anchor(
        RetryDnsHandle::new(pool, attempts),
        anchor.keys.clone().unwrap_or_default(),
    );
    match validator.lookup(question, request).first_answer().await {
        Ok(response) => Ok((response.into_message(), false)),
        Err(NetError::Dns(DnsError::Nsec { response, .. })) => Ok((response.into_message(), true)),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> (Vec<String>, Duration, usize, Vec<String>) {
        let host = Host::read(text.as_bytes());
        let servers = host.config.name_servers().iter();
        (
            servers.map(|server| server.ip.to_string()).collect(),
            host.options.timeout,
            host.options.attempts,
            host.dropped,
        )
    }

    #[test]
    fn an_unusable_line_takes_no_other_with_it() {
        let (servers, timeout, attempts, dropped) = read(
            "# a comment\n; another\n\nsearch not..a..name\ndomain -.-\nsortlist x\n\
             nameserver 192.0.2.53 # trailing\nnameserver fe80::1%eth0\nnameserver 2001:db8::1\n\
             nameserver host.example\noptions timeout:0 attempts:3 rotate ndots:2 trust-ad\nserver x\n",
        );
        assert_eq!(servers, ["192.0.2.53", "2001:db8::1"]);
        assert_eq!(timeout, Duration::from_secs(1), "as in the C library");
        assert_eq!(attempts, 3);
        assert_eq!(dropped.len(), 3, "{dropped:?}");
        assert!(dropped[0].contains("fe80::1%eth0") && dropped[0].contains("scope"));
        assert!(dropped[1].contains("host.example"));
        assert!(dropped[2].contains("server"));
    }

    #[test]
    fn the_options_stay_within_what_the_c_library_takes() {
        let (_, timeout, attempts, dropped) = read("options timeout:200 attempts:0\n");
        assert_eq!(timeout, Duration::from_secs(30));
        assert_eq!(attempts, 1);
        assert_eq!(dropped, [""; 0]);
        let (_, timeout, attempts, dropped) = read("options timeout:x attempts:\n");
        let defaults = ResolverOpts::default();
        assert_eq!((timeout, attempts), (defaults.timeout, defaults.attempts));
        assert_eq!(dropped.len(), 2);
    }

    fn anchor(name: &str, text: Option<&str>) -> Result<TrustAnchor, TrustAnchorError> {
        let file = format!("tabellarius-anchor-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(file);
        if let Some(text) = text {
            std::fs::write(&path, text).expect("written");
        }
        let read = TrustAnchor::read(&path);
        let _ = std::fs::remove_file(&path);
        read
    }

    #[test]
    fn a_trust_anchor_file_holds_the_keys_of_one_zone() {
        let key = |zone: &str| format!("{zone} 300 IN DNSKEY 257 3 15 {}=\n", "A".repeat(43));
        let one = anchor("one", Some(&[key("test."), key("test.")].concat()));
        assert_eq!(one.expect("read").zone().to_ascii(), "test.");

        let missing = anchor("missing", None).err();
        assert!(matches!(missing, Some(TrustAnchorError::Unreadable { .. })));
        for malformed in ["not a record\n", "test. 300 IN A 192.0.2.1\n"] {
            let read = anchor("malformed", Some(malformed)).err();
            assert!(
                matches!(read, Some(TrustAnchorError::Malformed { .. })),
                "{read:?}"
            );
        }
        for several in [String::new(), key("test.") + &key("example.")] {
            let read = anchor("several", Some(&several)).err();
            assert!(
                matches!(read, Some(TrustAnchorError::NotOneZone { .. })),
                "{read:?}"
            );
        }
    }
}
