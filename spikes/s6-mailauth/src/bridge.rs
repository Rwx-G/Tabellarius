//! The no-fork injection candidate: a `mail_auth::DnsCache` whose every
//! "cache read" is a lookup through one shared hickory resolver, the
//! stand-in for the `dns` crate's resolver (AD-29). A read that returns
//! `None` makes `mail-auth` query its own resolver, so the bridge answers
//! every read; the spike points that own resolver at the canary server, so
//! any read the bridge cannot answer shows up in the canary's query log.
//!
//! Every lookup is logged, in order, so the spike knows exactly which
//! queries `mail-auth` asked for.

use hickory_resolver::{
    TokioResolver,
    net::{DnsError as NetDnsError, NetError},
    proto::{
        op::ResponseCode,
        rr::{Name, RData},
    },
};
use mail_auth::{
    DnsCache, DnsError, DnssecStatus, Error, Mx, Negative, RecordSet, ResolverCache, TxtRecord,
    dkim::DomainKey, dmarc::DmarcRecord, dns::TxtRecordParser, spf::SpfRecord,
};
use std::{
    borrow::Borrow,
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::Instant,
};

/// One lookup `mail-auth` asked the bridge for.
pub struct Lookup {
    pub name: String,
    pub kind: &'static str,
    /// `ok`, `nxdomain`, `nodata`, or `error: <detail>`.
    pub outcome: String,
}

pub struct Bridge {
    resolver: TokioResolver,
    log: Mutex<Vec<Lookup>>,
    dmarc_from: Mutex<usize>,
}

type Answer<T> = Result<RecordSet<T>, Negative>;

enum Failure {
    NotFound(ResponseCode),
    Other(String),
}

impl Bridge {
    pub fn new(resolver: TokioResolver) -> Self {
        Bridge {
            resolver,
            log: Mutex::new(Vec::new()),
            dmarc_from: Mutex::new(0),
        }
    }

    /// Marks the next lookup as the first of the DMARC phase.
    pub fn mark_dmarc_phase(&self) {
        let len = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        *self
            .dmarc_from
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = len;
    }

    pub fn dmarc_phase_start(&self) -> usize {
        *self
            .dmarc_from
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn into_log(self) -> Vec<Lookup> {
        self.log
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn record(&self, name: &str, kind: &'static str, outcome: String) {
        let mut log = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        log.push(Lookup {
            name: name.to_string(),
            kind,
            outcome,
        });
    }

    /// Runs one resolver future from inside the synchronous cache read.
    /// `block_in_place` hands this worker's other tasks to another thread
    /// while the lookup runs; it needs the multi-thread runtime.
    fn block<F: Future>(future: F) -> F::Output {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
    }

    fn outcome_of<T>(result: &Result<T, Failure>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(Failure::NotFound(ResponseCode::NXDomain)) => "nxdomain".to_string(),
            Err(Failure::NotFound(code)) => format!("nodata ({code})"),
            Err(Failure::Other(detail)) => format!("error: {detail}"),
        }
    }

    fn lookup_txt(&self, name: &str) -> TxtRecord {
        let result = Self::block(async {
            let lookup = self
                .resolver
                .txt_lookup(
                    Name::from_str_relaxed(name).map_err(|e| Failure::Other(e.to_string()))?,
                )
                .await
                .map_err(failure)?;
            let mut records = Vec::new();
            for record in lookup.answers() {
                if let RData::TXT(txt) = &record.data {
                    records.push(
                        txt.txt_data
                            .iter()
                            .flat_map(|chunk| chunk.iter().copied())
                            .collect::<Vec<u8>>(),
                    );
                }
            }
            Ok(records)
        });
        self.record(name, "TXT", Self::outcome_of(&result));
        match result {
            Ok(records) => parse_txt(name, &records),
            Err(Failure::NotFound(code)) => {
                TxtRecord::Error(Error::Dns(DnsError::RecordNotFound(code)))
            }
            Err(Failure::Other(detail)) => TxtRecord::Error(Error::Dns(DnsError::Resolver(detail))),
        }
    }

    fn lookup_mx(&self, name: &str) -> Answer<Mx> {
        let result = Self::block(async {
            let lookup = self
                .resolver
                .mx_lookup(Name::from_str_relaxed(name).map_err(|e| Failure::Other(e.to_string()))?)
                .await
                .map_err(failure)?;
            let mut groups: Vec<(u16, Vec<Box<str>>)> = Vec::new();
            for record in lookup.answers() {
                if let RData::MX(mx) = &record.data {
                    let exchange = mx.exchange.to_lowercase().to_ascii().into_boxed_str();
                    match groups
                        .iter_mut()
                        .find(|(preference, _)| *preference == mx.preference)
                    {
                        Some((_, exchanges)) => exchanges.push(exchange),
                        None => groups.push((mx.preference, vec![exchange])),
                    }
                }
            }
            groups.sort_unstable_by_key(|(preference, _)| *preference);
            Ok(groups
                .into_iter()
                .map(|(preference, exchanges)| Mx {
                    preference,
                    exchanges: exchanges.into_boxed_slice(),
                })
                .collect::<Arc<[Mx]>>())
        });
        self.record(name, "MX", Self::outcome_of(&result));
        answer(result)
    }

    fn lookup_ipv4(&self, name: &str) -> Answer<Ipv4Addr> {
        let result = Self::block(async {
            let lookup = self
                .resolver
                .ipv4_lookup(
                    Name::from_str_relaxed(name).map_err(|e| Failure::Other(e.to_string()))?,
                )
                .await
                .map_err(failure)?;
            Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(a) => Some(a.0),
                    _ => None,
                })
                .collect::<Arc<[Ipv4Addr]>>())
        });
        self.record(name, "A", Self::outcome_of(&result));
        answer(result)
    }

    fn lookup_ipv6(&self, name: &str) -> Answer<Ipv6Addr> {
        let result = Self::block(async {
            let lookup = self
                .resolver
                .ipv6_lookup(
                    Name::from_str_relaxed(name).map_err(|e| Failure::Other(e.to_string()))?,
                )
                .await
                .map_err(failure)?;
            Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::AAAA(aaaa) => Some(aaaa.0),
                    _ => None,
                })
                .collect::<Arc<[Ipv6Addr]>>())
        });
        self.record(name, "AAAA", Self::outcome_of(&result));
        answer(result)
    }

    fn lookup_ptr(&self, addr: IpAddr) -> Answer<Box<str>> {
        let result = Self::block(async {
            let lookup = self.resolver.reverse_lookup(addr).await.map_err(failure)?;
            Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::PTR(ptr) => Some(ptr.to_lowercase().to_ascii().into_boxed_str()),
                    _ => None,
                })
                .collect::<Arc<[Box<str>]>>())
        });
        self.record(&addr.to_string(), "PTR", Self::outcome_of(&result));
        answer(result)
    }
}

fn failure(err: NetError) -> Failure {
    match &err {
        NetError::Dns(NetDnsError::NoRecordsFound(no_records)) => {
            Failure::NotFound(no_records.response_code)
        }
        _ => Failure::Other(err.to_string()),
    }
}

/// A cache entry for an A, AAAA, MX or PTR read. The entry type can only
/// hold a negative answer with a response code, so a resolver failure
/// (timeout, SERVFAIL) is reported as a `SERVFAIL` negative answer:
/// `mail-auth` then sees "no records" where its own resolver would have
/// reported a transient error.
fn answer<T>(result: Result<Arc<[T]>, Failure>) -> Answer<T> {
    match result {
        Ok(records) => Ok(RecordSet {
            records,
            dnssec_status: DnssecStatus::Indeterminate,
        }),
        Err(Failure::NotFound(code)) => Err(Negative { code }),
        Err(Failure::Other(_)) => Err(Negative {
            code: ResponseCode::ServFail,
        }),
    }
}

/// The TXT cache entry is typed: `mail-auth` treats an entry parsed as
/// another record type as a miss and queries its own resolver. The read
/// does not say which type the caller wants, so the type is inferred from
/// the name.
fn parse_txt(name: &str, records: &[Vec<u8>]) -> TxtRecord {
    if name.starts_with("_dmarc.") || name.contains("._report._dmarc.") {
        DmarcRecord::parse_records(records).into()
    } else if name.contains("._domainkey.") {
        DomainKey::parse_records(records).into()
    } else {
        SpfRecord::parse_records(records).into()
    }
}

/// Recovers the key a cache read was made with. `ResolverCache::get` is
/// generic over a borrowed form `Q` of the key and gives no way to read it
/// as a `str` or an `IpAddr`, but it does require `Q: Hash`, so the key is
/// rebuilt from the bytes its `Hash` impl writes. `check_key_recovery`
/// proves the rebuild at startup.
#[derive(Default)]
struct KeyBytes(Vec<u8>);

impl Hasher for KeyBytes {
    fn finish(&self) -> u64 {
        0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

fn key_bytes<Q: Hash + ?Sized>(key: &Q) -> Vec<u8> {
    let mut bytes = KeyBytes::default();
    key.hash(&mut bytes);
    bytes.0
}

/// `str` hashes as its bytes followed by `0xff`.
fn name_of<Q: Hash + ?Sized>(key: &Q) -> String {
    let mut bytes = key_bytes(key);
    if bytes.last() == Some(&0xff) {
        bytes.pop();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `IpAddr` hashes as its variant then its address; the address is the
/// trailing 4 or 16 bytes, told apart by the total length.
fn addr_of<Q: Hash + ?Sized>(key: &Q) -> Option<IpAddr> {
    let v4_len = key_bytes(&IpAddr::from(Ipv4Addr::UNSPECIFIED)).len();
    let v6_len = key_bytes(&IpAddr::from(Ipv6Addr::UNSPECIFIED)).len();
    let bytes = key_bytes(key);
    if bytes.len() == v4_len {
        let octets: [u8; 4] = bytes[bytes.len() - 4..].try_into().ok()?;
        Some(IpAddr::from(octets))
    } else if bytes.len() == v6_len {
        let octets: [u8; 16] = bytes[bytes.len() - 16..].try_into().ok()?;
        Some(IpAddr::from(octets))
    } else {
        None
    }
}

/// Fails when the key rebuild does not hold on this toolchain.
pub fn check_key_recovery() -> Result<(), String> {
    let name = "_dmarc.example.test.";
    if name_of::<str>(name) != name {
        return Err("str key rebuild failed".into());
    }
    for addr in ["192.0.2.25", "2001:db8::25"] {
        let addr: IpAddr = addr.parse().map_err(|_| "bad sample address")?;
        if addr_of(&addr) != Some(addr) {
            return Err(format!("IpAddr key rebuild failed for {addr}"));
        }
    }
    Ok(())
}

impl ResolverCache<Box<str>, TxtRecord> for Bridge {
    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(self.lookup_txt(&name_of(name)))
    }

    fn remove<Q>(&self, _: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: TxtRecord, _: Instant) {}
}

impl ResolverCache<Box<str>, Answer<Mx>> for Bridge {
    fn get<Q>(&self, name: &Q) -> Option<Answer<Mx>>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(self.lookup_mx(&name_of(name)))
    }

    fn remove<Q>(&self, _: &Q) -> Option<Answer<Mx>>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: Answer<Mx>, _: Instant) {}
}

impl ResolverCache<Box<str>, Answer<Ipv4Addr>> for Bridge {
    fn get<Q>(&self, name: &Q) -> Option<Answer<Ipv4Addr>>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(self.lookup_ipv4(&name_of(name)))
    }

    fn remove<Q>(&self, _: &Q) -> Option<Answer<Ipv4Addr>>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: Answer<Ipv4Addr>, _: Instant) {}
}

impl ResolverCache<Box<str>, Answer<Ipv6Addr>> for Bridge {
    fn get<Q>(&self, name: &Q) -> Option<Answer<Ipv6Addr>>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(self.lookup_ipv6(&name_of(name)))
    }

    fn remove<Q>(&self, _: &Q) -> Option<Answer<Ipv6Addr>>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: Answer<Ipv6Addr>, _: Instant) {}
}

impl ResolverCache<IpAddr, Answer<Box<str>>> for Bridge {
    fn get<Q>(&self, addr: &Q) -> Option<Answer<Box<str>>>
    where
        IpAddr: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        match addr_of(addr) {
            Some(addr) => Some(self.lookup_ptr(addr)),
            None => {
                self.record("?", "PTR", "error: key not recovered".to_string());
                None
            }
        }
    }

    fn remove<Q>(&self, _: &Q) -> Option<Answer<Box<str>>>
    where
        IpAddr: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: IpAddr, _: Answer<Box<str>>, _: Instant) {}
}

impl DnsCache for Bridge {
    type Txt = Bridge;
    type Mx = Bridge;
    type Ipv4 = Bridge;
    type Ipv6 = Bridge;
    type Ptr = Bridge;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(self)
    }

    fn mx(&self) -> Option<&Self::Mx> {
        Some(self)
    }

    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(self)
    }

    fn ipv6(&self) -> Option<&Self::Ipv6> {
        Some(self)
    }

    fn ptr(&self) -> Option<&Self::Ptr> {
        Some(self)
    }
}
