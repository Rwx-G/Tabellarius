//! Certificates checked against TLSA records (RFC 7672, section 3): which
//! records are usable, and what a match is worth.
//!
//! A DANE-EE record vouches for the certificate of the server, whatever its
//! names and dates. The DANE-TA records make trust anchors, and nothing else
//! is one: the certificates the server shows that match, and those that
//! `2 0 0` records hold whole, shown or not (RFC 7671, section 5.2.2).
//!
//! # Limits
//!
//! - An authority the server does not show is not found by a `2 1 0` record,
//!   which holds its key alone (RFC 7671, section 5.2.3 asks for no more). The
//!   data of a record with selector 1 is not read: a key that is none refuses
//!   every certificate.
//! - Of an anchor its name, its key and its name constraints count, as of any
//!   trust anchor (RFC 5280, section 6.1): not its dates, its CA flag or its
//!   path length.
//! - Names are read from the subject alternative names alone.
//! - rustls has to read the certificate of the server and take its signature,
//!   for a DANE-EE record too: not with an RSA key under 2048 bits, an
//!   unknown critical extension or a version before 3.
//! - Under DANE-TA the certificate of the server must not be marked as one of
//!   an authority (`CA:TRUE`), as webpki asks of any server.

use std::borrow::Cow;
use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::version::{TLS12, TLS13};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, OtherError, RootCertStore,
    SignatureScheme, SupportedProtocolVersion,
};
use tabellarius_crypto::{sha256, sha512};
use tabellarius_dns::TlsaRecords;
use tabellarius_dns::rdata::TLSA;
use tabellarius_dns::rdata::tlsa::{CertUsage, Matching, Selector};

use crate::client::{ClientTls, ConnectError, configuration, refusal};
use crate::policy::Policy;

/// Whatever the floor of the settings: a server with TLS 1.2 alone would get
/// no mail over TLS at all.
pub(crate) const VERSIONS: &[&SupportedProtocolVersion] = &[&TLS13, &TLS12];

/// The TLSA records a certificate is checked against, at least one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsableRecords {
    base: String,
    records: Vec<TLSA>,
}

/// Why a certificate is refused that no TLSA record vouches for: what
/// [`ConnectError::Certificate`] holds then.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("it matches no TLSA record of the server")]
pub struct MatchesNoRecord;

impl UsableRecords {
    /// Those of `found` that can be used; `None` when there is none, which is
    /// not the same as a host without records (RFC 7672, section 2.2).
    pub fn of(found: &TlsaRecords) -> Option<Self> {
        let usable: Vec<&TLSA> = found.records.iter().filter(|one| is_usable(one)).collect();
        // The weaker digest does not count beside the stronger one (RFC 7671,
        // section 9).
        let is_outdone = |record: &TLSA| {
            record.matching == Matching::Sha256
                && usable.iter().any(|other| {
                    other.matching == Matching::Sha512
                        && other.cert_usage == record.cert_usage
                        && other.selector == record.selector
                })
        };
        let mut records: Vec<TLSA> = usable
            .iter()
            .filter(|record| !is_outdone(record))
            .map(|&record| record.clone())
            .collect();
        // The DNS gives them in any order, and the same ones are the same.
        records.sort_by_cached_key(|record| {
            (
                u8::from(record.cert_usage),
                u8::from(record.selector),
                u8::from(record.matching),
                record.cert_data.clone(),
            )
        });
        (!records.is_empty()).then(|| Self {
            base: found.base.clone(),
            records,
        })
    }

    /// The TLSA base domain, which the server is asked for.
    pub(crate) fn base(&self) -> &str {
        &self.base
    }

    /// Whether the certificate may have to carry a name: one of them vouches for
    /// an authority, and not for the certificate itself.
    pub fn need_a_name(&self) -> bool {
        let mut usages = self.records.iter().map(|record| record.cert_usage);
        usages.any(|usage| usage == CertUsage::DaneTa)
    }

    /// Whether a record of `usage` matches `certificate`.
    fn match_one(&self, usage: CertUsage, certificate: &CertificateDer<'_>) -> bool {
        let mut of_usage = self.records.iter().filter(|one| one.cert_usage == usage);
        of_usage.any(|record| matches(record, certificate))
    }

    /// The authorities the records vouch for: among the certificates `shown`
    /// above that of the `server`, and in the records themselves.
    fn anchors(&self, server: &CertificateDer<'_>, shown: &[CertificateDer<'_>]) -> RootCertStore {
        let held = self
            .records
            .iter()
            .filter(|record| record.cert_usage == CertUsage::DaneTa && holds_certificate(record))
            .map(|record| CertificateDer::from(record.cert_data.as_slice()));
        let matching = shown
            .iter()
            .filter(|one| self.match_one(CertUsage::DaneTa, one))
            .cloned();
        let mut authorities: Vec<CertificateDer<'_>> = Vec::new();
        for authority in matching.chain(held) {
            if authority != *server && !authorities.contains(&authority) {
                authorities.push(authority);
            }
        }
        let mut anchors = RootCertStore::empty();
        anchors.add_parsable_certificates(authorities);
        anchors
    }
}

fn is_usable(record: &TLSA) -> bool {
    let has_its_length = match record.matching {
        Matching::Raw => !record.cert_data.is_empty(),
        Matching::Sha256 => record.cert_data.len() == sha256(&[]).len(),
        Matching::Sha512 => record.cert_data.len() == sha512(&[]).len(),
        Matching::Unassigned(_) | Matching::Private => false,
    };
    // Data that is no certificate would refuse every one (RFC 6698, section
    // 4.1).
    let is_well_formed = !holds_certificate(record)
        || RootCertStore::empty()
            .add(record.cert_data.as_slice().into())
            .is_ok();
    has_its_length
        && is_well_formed
        && matches!(record.cert_usage, CertUsage::DaneTa | CertUsage::DaneEe)
        && matches!(record.selector, Selector::Full | Selector::Spki)
}

/// Whether the data of `record` is a whole certificate.
fn holds_certificate(record: &TLSA) -> bool {
    record.selector == Selector::Full && record.matching == Matching::Raw
}

/// Whether the data of `record` is that of `certificate`.
fn matches(record: &TLSA, certificate: &CertificateDer<'_>) -> bool {
    let selected: Cow<'_, [u8]> = match record.selector {
        Selector::Full => certificate.as_ref().into(),
        Selector::Spki => match ParsedCertificate::try_from(certificate) {
            Ok(parsed) => parsed.subject_public_key_info().to_vec().into(),
            Err(_) => return false,
        },
        Selector::Unassigned(_) | Selector::Private => return false,
    };
    match record.matching {
        Matching::Raw => *selected == *record.cert_data,
        Matching::Sha256 => sha256(&selected) == *record.cert_data,
        Matching::Sha512 => sha512(&selected) == *record.cert_data,
        Matching::Unassigned(_) | Matching::Private => false,
    }
}

impl ClientTls {
    /// What makes the handshake with the server `records` are about: one of them
    /// must vouch for its certificate, and under DANE-TA it must also carry one
    /// of `names`.
    pub(crate) fn configuration_with_dane(
        &self,
        records: &Arc<UsableRecords>,
        names: &[String],
    ) -> Result<ClientConfig, ConnectError> {
        // The end of an alias may be no name a certificate can carry, which
        // takes nothing from the others.
        let names = names.iter().filter_map(|name| dns_name(name).ok());
        let policy = Policy::read(&(self.policy)())?.for_smtp();
        let verifier = Verifier {
            records: Arc::clone(records),
            names: names.collect(),
            algorithms: policy.provider().signature_verification_algorithms,
        };
        let mut config = configuration(&policy, VERSIONS, &self.clock)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        // A session that is resumed shows no certificate.
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

pub(crate) fn dns_name(text: &str) -> Result<ServerName<'static>, ConnectError> {
    DnsName::try_from(text.to_owned())
        .map(ServerName::DnsName)
        .map_err(|_| ConnectError::NotAName)
}

/// As [`refusal`], with [`MatchesNoRecord`] taken out of what rustls wraps it
/// in, which has no text for it.
pub(crate) fn refusal_with_dane(error: io::Error) -> ConnectError {
    let of_rustls = error.get_ref().and_then(|inner| inner.downcast_ref());
    match of_rustls {
        Some(rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(cause))))
            if cause.is::<MatchesNoRecord>() =>
        {
            ConnectError::Certificate(io::Error::other(MatchesNoRecord))
        }
        _ => refusal(error),
    }
}

/// Checks the certificate of a server against its TLSA records.
#[derive(Debug)]
pub(crate) struct Verifier {
    pub(crate) records: Arc<UsableRecords>,
    /// The names of which the certificate must carry one, under DANE-TA.
    pub(crate) names: Vec<ServerName<'static>>,
    pub(crate) algorithms: WebPkiSupportedAlgorithms,
}

impl Verifier {
    /// Whether the certificate `server` leads to one of `anchors`, is valid at
    /// `now` and has one of the names. The chain is checked once, whatever the
    /// server shows: webpki bounds the work of one check.
    fn check_chain(
        &self,
        server: &CertificateDer<'_>,
        shown: &[CertificateDer<'_>],
        anchors: &RootCertStore,
        now: UnixTime,
    ) -> Result<(), rustls::Error> {
        let server = ParsedCertificate::try_from(server)?;
        verify_server_cert_signed_by_trust_anchor(
            &server,
            anchors,
            shown,
            now,
            self.algorithms.all,
        )?;
        let mut refused = Err(CertificateError::NotValidForName.into());
        for name in &self.names {
            refused = verify_server_name(&server, name);
            if refused.is_ok() {
                break;
            }
        }
        refused
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        server: &CertificateDer<'_>,
        shown: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.records.match_one(CertUsage::DaneEe, server) {
            return Ok(ServerCertVerified::assertion());
        }
        let anchors = self.records.anchors(server, shown);
        if anchors.is_empty() {
            let no_match = OtherError(Arc::new(MatchesNoRecord));
            return Err(CertificateError::Other(no_match).into());
        }
        self.check_chain(server, shown, &anchors, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::{
        DNS_ANSWER_MAX_BYTES, DNS_ANSWER_RECORDS_MAX, OUTBOUND_TLSA_RECORDS_BYTES,
    };

    use super::*;

    #[test]
    fn the_largest_answer_takes_what_is_reserved_for_it() {
        // What an allocator adds to one piece of memory, at most.
        const OF_A_PIECE: usize = 24;
        for count in [1, DNS_ANSWER_RECORDS_MAX / 2 + 1, DNS_ANSWER_RECORDS_MAX] {
            let data = vec![7; DNS_ANSWER_MAX_BYTES / count];
            let records = vec![TLSA::new(3.into(), 1.into(), 0.into(), data); count];
            let base = "mx.example.net".to_owned();
            let usable = UsableRecords::of(&TlsaRecords { base, records }).expect("usable");
            assert_eq!(usable.records.len(), count);
            let of_each = usable.records.iter();
            let data: usize = of_each
                .map(|record| record.cert_data.capacity() + OF_A_PIECE)
                .sum();
            let held = data + usable.records.capacity() * size_of::<TLSA>();
            assert!(
                held as u64 <= OUTBOUND_TLSA_RECORDS_BYTES,
                "{count}: {held}"
            );
        }
    }
}
