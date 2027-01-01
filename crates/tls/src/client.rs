//! Connections of the server to others.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ConfigBuilder, RootCertStore, SupportedProtocolVersion, WantsVerifier};
use tabellarius_types::Clock;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;

use crate::policy::{InvalidPolicy, Policy, PolicySource};
use crate::server::ClockTime;

/// Where the operating system keeps the certificates of the certification
/// authorities it trusts: Debian and its derivatives, then the RHEL family,
/// whose second path is the older of the two.
const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
];

/// The certification authorities a client trusts.
#[derive(Clone, Debug)]
pub struct TrustAnchors(Arc<RootCertStore>);

/// Why no certification authority can be trusted.
#[derive(Debug, thiserror::Error)]
pub enum TrustAnchorsError {
    /// The operating system has no file of them where one is expected.
    #[error("no file of certification authorities: none of {} exists", .0.join(", "))]
    NoBundle(Vec<String>),
    /// The file cannot be read.
    #[error("cannot read the certification authorities of {}: {source}", path.display())]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The file holds none.
    #[error("{} holds no certification authority", .0.display())]
    Empty(PathBuf),
}

impl TrustAnchors {
    /// Those the operating system trusts now: it updates them, and an
    /// Operator adds one there.
    pub async fn of_system() -> Result<Self, TrustAnchorsError> {
        let paths: Vec<&Path> = SYSTEM_BUNDLES.iter().map(Path::new).collect();
        Self::of_first(&paths).await
    }

    /// Those of the first of `paths` that exists.
    pub(crate) async fn of_first(paths: &[&Path]) -> Result<Self, TrustAnchorsError> {
        for &path in paths {
            match Self::read(path).await {
                Err(TrustAnchorsError::Unreadable { source, .. })
                    if source.kind() == io::ErrorKind::NotFound => {}
                read => return read,
            }
        }
        let paths = paths.iter().map(|path| path.display().to_string());
        Err(TrustAnchorsError::NoBundle(paths.collect()))
    }

    /// Those of the PEM file `path`. A certificate rustls cannot read is
    /// left out, as in any TLS library: one of them must not cost the
    /// others.
    pub async fn read(path: &Path) -> Result<Self, TrustAnchorsError> {
        let pem = tokio::fs::read(path)
            .await
            .map_err(|source| TrustAnchorsError::Unreadable {
                path: path.to_owned(),
                source,
            })?;
        let mut anchors = RootCertStore::empty();
        anchors
            .add_parsable_certificates(CertificateDer::pem_slice_iter(&pem).filter_map(Result::ok));
        if anchors.is_empty() {
            return Err(TrustAnchorsError::Empty(path.to_owned()));
        }
        Ok(Self(Arc::new(anchors)))
    }

    pub(crate) fn store(&self) -> Arc<RootCertStore> {
        Arc::clone(&self.0)
    }

    /// Whether both were read at once.
    pub(crate) fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// Why a server was not reached over TLS.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// The policy in use is none.
    #[error(transparent)]
    Policy(#[from] InvalidPolicy),
    /// The host is not a name a certificate can have.
    #[error("the host is not a name")]
    NotAName,
    /// The server showed a certificate that is refused, or none.
    #[error("the certificate of the server is refused: {0}")]
    Certificate(#[source] io::Error),
    /// The handshake failed for another reason.
    #[error("the TLS handshake failed: {0}")]
    Handshake(#[source] io::Error),
}

/// A connection to a server over TLS.
pub type ClientStream<S> = tokio_rustls::client::TlsStream<S>;

/// Makes the TLS connections of the server to others.
pub struct ClientTls {
    pub(crate) policy: PolicySource,
    pub(crate) clock: Arc<dyn Clock>,
}

impl ClientTls {
    /// Connections under the policy `policy` gives at each.
    pub fn new(policy: PolicySource, clock: Arc<dyn Clock>) -> Self {
        Self { policy, clock }
    }

    /// Makes the handshake with the server `host` over `stream`; it must
    /// show a certificate for that name which `anchors` vouch for. The
    /// caller bounds the time.
    pub async fn connect<S>(
        &self,
        anchors: &TrustAnchors,
        host: &str,
        stream: S,
    ) -> Result<ClientStream<S>, ConnectError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let host = ServerName::try_from(host.to_owned()).map_err(|_| ConnectError::NotAName)?;
        let policy = Policy::read(&(self.policy)())?;
        let config = configuration(&policy, policy.versions(), &self.clock)?
            .with_root_certificates(Arc::clone(&anchors.0))
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
            .connect(host, stream)
            .await
            .map_err(refusal)
    }
}

/// Why the handshake that ended with `error` failed.
pub(crate) fn refusal(error: io::Error) -> ConnectError {
    let of_rustls = error.get_ref().and_then(|inner| inner.downcast_ref());
    match of_rustls {
        Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented) => {
            ConnectError::Certificate(error)
        }
        _ => ConnectError::Handshake(error),
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the one place that builds client configurations (AD-10)"
)]
pub(crate) fn configuration(
    policy: &Policy,
    versions: &[&'static SupportedProtocolVersion],
    clock: &Arc<dyn Clock>,
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, InvalidPolicy> {
    let time = Arc::new(ClockTime(Arc::clone(clock)));
    ClientConfig::builder_with_details(policy.provider(), time)
        .with_protocol_versions(versions)
        .map_err(InvalidPolicy::Refused)
}
