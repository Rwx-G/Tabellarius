//! Connections to the mail servers of others, which are of any age and mostly
//! show certificates nobody vouches for.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;

use crate::client::{ClientStream, ClientTls, ConnectError, TrustAnchors, configuration, refusal};
use crate::dane::VERSIONS;
use crate::policy::Policy;
use crate::server::version_name;

/// How the certificate of a mail server is checked.
#[derive(Clone, Debug)]
pub enum CertificateCheck {
    /// These authorities must vouch for it, for the name of the server.
    Authorities(TrustAnchors),
    /// Not at all, and neither is the signature of the handshake: rustls
    /// refuses an RSA key of 1024 bits, which would have the mail leave in
    /// plaintext and protect nobody. Whoever is on the way can be the server
    /// then, and only who listens is kept out.
    Nothing,
}

/// Two are the same when the authorities were read at once.
impl PartialEq for CertificateCheck {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Authorities(one), Self::Authorities(other)) => one.is(other),
            (Self::Nothing, Self::Nothing) => true,
            (Self::Authorities(_), Self::Nothing) | (Self::Nothing, Self::Authorities(_)) => false,
        }
    }
}

impl Eq for CertificateCheck {}

/// The versions of TLS a mail server is offered, whatever the floor of the
/// settings, by the names a trace has for them.
pub fn versions_offered_to_mail_servers() -> Vec<&'static str> {
    let versions = VERSIONS.iter().map(|version| version.version);
    versions.filter_map(version_name).collect()
}

impl ClientTls {
    /// Makes the handshake with the mail server `host` over `stream`, whose
    /// certificate is checked as `check` says. The caller bounds the time.
    pub async fn connect_to_mail_server<S>(
        &self,
        check: &CertificateCheck,
        host: &str,
        stream: S,
    ) -> Result<ClientStream<S>, ConnectError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let host = ServerName::try_from(host.to_owned()).map_err(|_| ConnectError::NotAName)?;
        let config = self.configuration_for_mail(check)?;
        TlsConnector::from(Arc::new(config))
            .connect(host, stream)
            .await
            .map_err(refusal)
    }

    fn configuration_for_mail(
        &self,
        check: &CertificateCheck,
    ) -> Result<ClientConfig, ConnectError> {
        let policy = Policy::read(&(self.policy)())?.for_smtp();
        let builder = configuration(&policy, VERSIONS, &self.clock)?;
        let mut config = match check {
            CertificateCheck::Authorities(anchors) => builder
                .with_root_certificates(anchors.store())
                .with_no_client_auth(),
            CertificateCheck::Nothing => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Unchecked))
                .with_no_client_auth(),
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
