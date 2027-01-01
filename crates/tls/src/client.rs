//! Connections of the server to others.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ConfigBuilder, PeerIncompatible,
    RootCertStore, SupportedProtocolVersion, WantsVerifier,
};
use tabellarius_types::Clock;
use tabellarius_types::limits::TRUST_ANCHORS_AGE_MAX;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use crate::dane::MatchesNoRecord;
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

/// The certification authorities the operating system trusts, read once for all
/// who use them at the same time. They are read again once nobody has them, and
/// after [`TRUST_ANCHORS_AGE_MAX`]: the operating system updates them.
pub struct SharedAnchors {
    clock: Arc<dyn Clock>,
    /// The file they are in; none for that of the operating system.
    pub(crate) file: Option<PathBuf>,
    last: Mutex<(Weak<RootCertStore>, Duration)>,
}

impl SharedAnchors {
    /// Those of the operating system, whose age `clock` tells.
    pub fn of_system(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            file: None,
            last: Mutex::default(),
        }
    }

    /// Those to use now.
    pub async fn get(&self) -> Result<TrustAnchors, TrustAnchorsError> {
        let mut last = self.last.lock().await;
        let now = self.clock.monotonic();
        let (held, read_at) = &*last;
        if let Some(anchors) = held.upgrade()
            && now.saturating_sub(*read_at) < TRUST_ANCHORS_AGE_MAX
        {
            return Ok(TrustAnchors(anchors));
        }
        let anchors = match &self.file {
            Some(file) => TrustAnchors::read(file).await?,
            None => TrustAnchors::of_system().await?,
        };
        *last = (Arc::downgrade(&anchors.0), now);
        Ok(anchors)
    }
}

/// What is wrong with the certificate of a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateFault {
    /// It is for another name.
    Name,
    /// Its time is over.
    Expired,
    /// No chain that holds leads from it to an authority, or no TLSA record of
    /// the server vouches for it.
    Untrusted,
    /// Another thing: it is not valid yet, or a signature is wrong.
    Other,
}

impl From<&CertificateError> for CertificateFault {
    fn from(error: &CertificateError) -> Self {
        match error {
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                Self::Name
            }
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => Self::Expired,
            // What rustls has no name of its own for is wrong with the chain, as
            // the certificate of an authority in the place of that of a server.
            CertificateError::UnknownIssuer | CertificateError::Other(_) => Self::Untrusted,
            _ => Self::Other,
        }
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

impl ConnectError {
    /// What is wrong with the certificate of the server, if that is why.
    pub fn certificate_fault(&self) -> Option<CertificateFault> {
        let Self::Certificate(error) = self else {
            return None;
        };
        if error
            .get_ref()
            .is_some_and(|cause| cause.is::<MatchesNoRecord>())
        {
            return Some(CertificateFault::Untrusted);
        }
        Some(match of_rustls(error) {
            Some(rustls::Error::InvalidCertificate(error)) => error.into(),
            _ => CertificateFault::Other,
        })
    }

    /// Whether the server knows no version of TLS this one offers, by its own
    /// words: no list of groups would change that.
    pub fn refuses_version(&self) -> bool {
        let Self::Handshake(error) = self else {
            return false;
        };
        matches!(
            of_rustls(error),
            Some(
                rustls::Error::AlertReceived(AlertDescription::ProtocolVersion)
                    | rustls::Error::PeerIncompatible(
                        PeerIncompatible::ServerDoesNotSupportTls12Or13
                            | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
                            | PeerIncompatible::SupportedVersionsExtensionRequired
                    )
            )
        )
    }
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
    match of_rustls(&error) {
        Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented) => {
            ConnectError::Certificate(error)
        }
        _ => ConnectError::Handshake(error),
    }
}

fn of_rustls(error: &io::Error) -> Option<&rustls::Error> {
    error.get_ref()?.downcast_ref()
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
