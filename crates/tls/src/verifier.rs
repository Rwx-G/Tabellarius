//! A certification authority that verifies a TLS-ALPN-01 challenge, for the
//! tests of the crates that answer one; only test builds have it, since it
//! accepts any certificate.

use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

/// The certificate the server at the other end of `stream` answers a
/// challenge for `host` with, in DER, once it closed the connection without
/// another byte.
pub async fn challenge_certificate<S>(host: &str, stream: S) -> io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut config = client_config(&[&rustls::version::TLS13, &rustls::version::TLS12]);
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let host = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let mut connected = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(host, stream)
        .await?;
    if connected.read(&mut [0]).await? > 0 {
        return Err(io::Error::other("something follows the handshake"));
    }
    let connection = connected.get_ref().1;
    if connection.alpn_protocol() != Some(b"acme-tls/1") {
        return Err(io::Error::other("another protocol was negotiated"));
    }
    let shown = connection.peer_certificates().and_then(<[_]>::first);
    shown
        .map(|certificate| certificate.to_vec())
        .ok_or_else(|| io::Error::other("no certificate was shown"))
}

/// The SHA-256 of `bytes`, which the certificate of a challenge holds.
pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    let suite = TLS13_AES_128_GCM_SHA256.tls13();
    suite.map_or_else(Vec::new, |suite| {
        suite.common.hash_provider.hash(bytes).as_ref().to_vec()
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "a client no policy of the crate makes"
)]
pub(crate) fn client_config(versions: &[&'static SupportedProtocolVersion]) -> ClientConfig {
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(versions);
    #[expect(clippy::expect_used, reason = "the provider knows both versions")]
    builder
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth()
}

/// Accepts any certificate, as a certification authority does which then
/// looks at it itself.
#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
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
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
