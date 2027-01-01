//! Connections to the mail servers of others, which are of any age and mostly
//! show certificates nobody vouches for.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;

use crate::client::{ClientStream, ClientTls, ConnectError, TrustAnchors, configuration, refusal};
use crate::dane::{UsableRecords, VERSIONS, dns_name, refusal_with_dane};
use crate::policy::{InvalidPolicy, Policy};
use crate::server::version_name;

/// How the certificate of a mail server is checked.
#[derive(Clone, Debug)]
pub enum CertificateCheck {
    /// These authorities must vouch for it, for the name of the server.
    Authorities(TrustAnchors),
    /// One of the TLSA records of the server must vouch for it (RFC 7672), and
    /// nothing else can.
    Records {
        /// Those that are usable.
        records: Arc<UsableRecords>,
        /// The names it must carry one of, under an authority a record vouches
        /// for. One that no certificate can carry is passed over.
        names: Arc<[String]>,
    },
    /// Not at all, and neither is the signature of the handshake: rustls
    /// refuses an RSA key of 1024 bits, which would have the mail leave in
    /// plaintext and protect nobody. Whoever is on the way can be the server
    /// then, and only who listens is kept out.
    Nothing,
    /// Not at all either, but what these authorities would have said comes with
    /// the connection ([`MailStream::refused`]).
    Reported(TrustAnchors),
}

/// Two are the same when the authorities were read at once, or the records and
/// the names say the same.
impl PartialEq for CertificateCheck {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Authorities(one), Self::Authorities(other))
            | (Self::Reported(one), Self::Reported(other)) => one.is(other),
            (
                Self::Records { records, names },
                Self::Records {
                    records: of_other,
                    names: names_of_other,
                },
            ) => records == of_other && names == names_of_other,
            (Self::Nothing, Self::Nothing) => true,
            (
                Self::Authorities(_) | Self::Records { .. } | Self::Nothing | Self::Reported(_),
                _,
            ) => false,
        }
    }
}

impl Eq for CertificateCheck {}

/// The groups of the key exchange a mail server is offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Groups {
    /// Those of the settings in their order, and classical ones if they have
    /// none.
    AsSet,
    /// The classical ones alone. The first message is a few hundred
    /// bytes then, where some servers and what stands before them drop a longer
    /// one.
    Classical,
}

/// What one connection to a mail server offers, by the settings of the moment it
/// was asked for ([`ClientTls::offer`]).
pub struct Offer(Policy);

impl Offer {
    /// Whether a post-quantum group is among those offered. A classical one
    /// always is.
    pub fn has_post_quantum(&self) -> bool {
        self.0.has_post_quantum()
    }
}

/// The versions of TLS a mail server is offered, whatever the floor of the
/// settings, by the names a trace has for them.
pub fn versions_offered_to_mail_servers() -> Vec<&'static str> {
    let versions = VERSIONS.iter().map(|version| version.version);
    versions.filter_map(version_name).collect()
}

/// A connection to a mail server over TLS.
pub struct MailStream<S> {
    /// The connection.
    pub stream: ClientStream<S>,
    /// Why the certificate would have been refused, under
    /// [`CertificateCheck::Reported`] alone.
    pub refused: Option<ConnectError>,
}

impl ClientTls {
    /// What a mail server is offered now, with these `groups`.
    ///
    /// Where a message goes in plaintext if this fails, as `or_plaintext` says, an
    /// offer that no other with TLS can better has every default suite and classical
    /// group after those of the settings.
    pub fn offer(&self, groups: Groups, or_plaintext: bool) -> Result<Offer, InvalidPolicy> {
        let policy = Policy::read(&(self.policy)())?.for_mail_servers();
        let policy = match groups {
            Groups::AsSet => policy,
            Groups::Classical => policy.with_classical_groups_alone(),
        };
        // One with a post-quantum group is followed by classical ones alone.
        let is_last = !policy.has_post_quantum();
        Ok(Offer(match or_plaintext && is_last {
            true => policy.before_plaintext(),
            false => policy,
        }))
    }

    /// Makes the handshake with the mail server `host` over `stream`, which is
    /// offered `offer` and whose certificate is checked as `check` says. By TLSA
    /// records, their base domain is asked for in its place. The caller bounds
    /// the time.
    pub async fn connect_to_mail_server<S>(
        &self,
        offer: &Offer,
        check: &CertificateCheck,
        host: &str,
        stream: S,
    ) -> Result<MailStream<S>, ConnectError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let host = match check {
            CertificateCheck::Records { records, .. } => dns_name(records.base())?,
            CertificateCheck::Authorities(_)
            | CertificateCheck::Nothing
            | CertificateCheck::Reported(_) => {
                ServerName::try_from(host.to_owned()).map_err(|_| ConnectError::NotAName)?
            }
        };
        let found = Arc::default();
        let config = self.configuration_for_mail(&offer.0, check, &found)?;
        let connecting = TlsConnector::from(Arc::new(config)).connect(host, stream);
        let stream = connecting.await.map_err(refusal_with_dane)?;
        let found = found.lock().unwrap_or_else(PoisonError::into_inner).take();
        Ok(MailStream {
            stream,
            refused: found.map(|error| refusal(io::Error::other(error))),
        })
    }

    fn configuration_for_mail(
        &self,
        policy: &Policy,
        check: &CertificateCheck,
        found: &Arc<Mutex<Option<rustls::Error>>>,
    ) -> Result<ClientConfig, ConnectError> {
        if let CertificateCheck::Records { records, names } = check {
            return self.configuration_with_dane(policy, records, names);
        }
        let builder = configuration(policy, VERSIONS, &self.clock)?;
        let mut config = match check {
            CertificateCheck::Authorities(anchors) => builder
                .with_root_certificates(anchors.store())
                .with_no_client_auth(),
            CertificateCheck::Records { .. } | CertificateCheck::Nothing => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Unchecked))
                .with_no_client_auth(),
            CertificateCheck::Reported(anchors) => {
                let check =
                    WebPkiServerVerifier::builder_with_provider(anchors.store(), policy.provider())
                        .build()
                        // No list of revoked certificates is given, and there
                        // are anchors.
                        .map_err(|error| ConnectError::Handshake(io::Error::other(error)))?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(Reporting {
                        check,
                        found: Arc::clone(found),
                    }))
                    .with_no_client_auth()
            }
        };
        // Each connection has a configuration of its own, so nothing would
        // resume a session.
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

/// Takes every certificate and every signature.
#[derive(Debug)]
struct Unchecked;

/// Whatever a server of any age signs with: nobody looks at what it signed.
const EVERY_SCHEME: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::ED448,
    SignatureScheme::ECDSA_SHA1_Legacy,
    SignatureScheme::RSA_PKCS1_SHA1,
];

impl ServerCertVerifier for Unchecked {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        EVERY_SCHEME.to_vec()
    }
}

/// Takes what [`Unchecked`] does, and notes the first thing `check` refuses.
#[derive(Debug)]
struct Reporting {
    check: Arc<WebPkiServerVerifier>,
    found: Arc<Mutex<Option<rustls::Error>>>,
}

impl Reporting {
    fn note<T>(&self, checked: Result<T, rustls::Error>) {
        if let Err(error) = checked {
            let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
            found.get_or_insert(error);
        }
    }
}

impl ServerCertVerifier for Reporting {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let check = &self.check;
        self.note(check.verify_server_cert(end_entity, intermediates, name, ocsp, now));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.note(
            self.check
                .verify_tls12_signature(message, certificate, signed),
        );
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.note(
            self.check
                .verify_tls13_signature(message, certificate, signed),
        );
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        EVERY_SCHEME.to_vec()
    }
}
