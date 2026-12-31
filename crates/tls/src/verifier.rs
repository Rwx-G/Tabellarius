//! Clients no policy of the crate makes, for the tests of the crates that
//! serve them: a certification authority that verifies a TLS-ALPN-01
//! challenge, and a peer that sends handshake messages of its own. Only test
//! builds have them, since they accept any certificate.

use std::io;
use std::sync::{Arc, OnceLock};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::cipher::{
    AeadKey, Iv, MessageDecrypter, MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::{CipherSuiteCommon, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ConnectionTrafficSecrets, ContentType, DigitallySignedStruct, SignatureScheme,
    SupportedCipherSuite, SupportedProtocolVersion, Tls13CipherSuite,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

/// The key [`Certificate::from_chain`](crate::Certificate::from_chain) takes,
/// for the test server of a crate that does not depend on `crypto`.
pub use tabellarius_crypto::{SigningKey, SigningKeyType};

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

/// The first byte of a `KeyUpdate`, a handshake message a peer may send once
/// the handshake is over (RFC 8446, section 4.6.3). In a text it is a control
/// character.
pub const KEY_UPDATE: u8 = 24;

/// Makes the handshake with `host` over `stream`. What is written afterwards
/// is data, until a write that starts with [`KEY_UPDATE`]: that one, and all
/// that follows, is said to be of a handshake.
pub async fn connect_to_go_on_with_handshakes<S>(
    host: &str,
    stream: S,
) -> io::Result<crate::ClientStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let suite = TLS13_AES_128_GCM_SHA256.tls13();
    let suite = suite.ok_or_else(|| io::Error::other("a suite of TLS 1.3"))?;
    let mut provider = default_provider();
    provider.cipher_suites = vec![SupportedCipherSuite::Tls13(relabelling(suite))];
    let mut config = config_with(provider, &[&rustls::version::TLS13]);
    config.resumption = Resumption::disabled();
    let host = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(host, stream)
        .await
}

/// `suite`, whose records are of a handshake from [`KEY_UPDATE`] on.
fn relabelling(suite: &'static Tls13CipherSuite) -> &'static Tls13CipherSuite {
    static RELABELLING: OnceLock<Tls13CipherSuite> = OnceLock::new();
    static CIPHER: OnceLock<Relabelling> = OnceLock::new();
    RELABELLING.get_or_init(|| Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: suite.common.suite,
            hash_provider: suite.common.hash_provider,
            confidentiality_limit: suite.common.confidentiality_limit,
        },
        hkdf_provider: suite.hkdf_provider,
        aead_alg: CIPHER.get_or_init(|| Relabelling(suite.aead_alg)),
        quic: None,
    })
}

struct Relabelling(&'static dyn Tls13AeadAlgorithm);

impl Tls13AeadAlgorithm for Relabelling {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(RelabellingCipher {
            cipher: self.0.encrypter(key, iv),
            is_of_handshake: false,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.0.extract_keys(key, iv)
    }
}

struct RelabellingCipher {
    cipher: Box<dyn MessageEncrypter>,
    is_of_handshake: bool,
}

impl MessageEncrypter for RelabellingCipher {
    fn encrypt(
        &mut self,
        mut record: OutboundPlainMessage<'_>,
        number: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        if record.typ == ContentType::ApplicationData {
            self.is_of_handshake |= record.payload.to_vec().first() == Some(&KEY_UPDATE);
            if self.is_of_handshake {
                record.typ = ContentType::Handshake;
            }
        }
        self.cipher.encrypt(record, number)
    }

    fn encrypted_payload_len(&self, length: usize) -> usize {
        self.cipher.encrypted_payload_len(length)
    }
}

/// The SHA-256 of `bytes`, which the certificate of a challenge holds.
pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    let suite = TLS13_AES_128_GCM_SHA256.tls13();
    suite.map_or_else(Vec::new, |suite| {
        suite.common.hash_provider.hash(bytes).as_ref().to_vec()
    })
}

pub(crate) fn client_config(versions: &[&'static SupportedProtocolVersion]) -> ClientConfig {
    config_with(default_provider(), versions)
}

#[expect(
    clippy::disallowed_methods,
    reason = "a client no policy of the crate makes"
)]
fn config_with(
    provider: CryptoProvider,
    versions: &[&'static SupportedProtocolVersion],
) -> ClientConfig {
    let builder =
        ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions);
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
