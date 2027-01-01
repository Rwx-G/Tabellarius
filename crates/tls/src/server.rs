//! Handshakes the server answers.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustls::pki_types::UnixTime;
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::time_provider::TimeProvider;
use rustls::{CipherSuite, CommonState, ProtocolVersion, ServerConfig};
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::TLS_HANDSHAKE_TIMEOUT;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::LazyConfigAcceptor;

use crate::certificates::{Certificate, Certificates};
use crate::client::ClientStream;
use crate::faults::LoggedFaults;
use crate::policy::{InvalidPolicy, Policy, PolicySource, PolicyText};

/// The protocol a certification authority offers to verify a TLS-ALPN-01
/// challenge (RFC 8737, section 6.2).
const ACME_TLS: &[u8] = b"acme-tls/1";
const HTTP_1_1: &[u8] = b"http/1.1";
/// The protocol a client of IMAP may offer (RFC 9051, section 11.1).
const IMAP: &[u8] = b"imap";

/// What a listener serves behind TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Serves<'a> {
    /// HTTPS, and with it the TLS-ALPN-01 challenges.
    Https,
    /// SMTP, whose peers may know no post-quantum group, and many of which
    /// name no host.
    Smtp {
        /// The host whose certificate a peer gets that names none, or one
        /// without a certificate valid now: refused, it would send its mail
        /// in plaintext. It is served expired or not begun too. A sender that
        /// checks it stops then, as it does without `STARTTLS`; one that does
        /// not keeps its encryption; and one that compares it with a DANE-EE
        /// record ignores the dates (RFC 7672, section 3.1.1).
        mail_host: &'a DomainName,
    },
    /// IMAP, whose peers sign in: a client that does not take the certificate
    /// stops there, so it is a valid one or none.
    Imap {
        /// The host whose certificate a peer gets that names none.
        mail_host: &'a DomainName,
    },
    /// The submission of mail, whose peers sign in too. No protocol has a name
    /// for it that a client would offer.
    Submission {
        /// The host whose certificate a peer gets that names none.
        mail_host: &'a DomainName,
    },
}

/// A connection of a peer over TLS.
pub type ServerStream<S> = tokio_rustls::server::TlsStream<S>;

/// What came of a handshake.
#[derive(Debug)]
pub enum Accepted<S> {
    /// The peer is served over it.
    Stream(Box<ServerStream<S>>),
    /// It verified a challenge: the connection is closed.
    Challenge,
}

/// Why a handshake did not succeed.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// The peer named no host.
    #[error("the peer named no host")]
    NoName,
    /// The peer named a host without a certificate, or whose certificate is
    /// not valid now.
    #[error("the peer named a host the server has no valid certificate for")]
    UnknownName,
    /// On SMTP, the host the peer named has no certificate valid now, and
    /// the mail host has none at all; where peers sign in, the peer named the
    /// mail host or none, and the mail host has no certificate valid now.
    #[error("the server has no certificate for its mail host")]
    NoCertificate,
    /// The peer asked for the answer to a challenge that is not in progress.
    #[error("no challenge is in progress for the host the peer named")]
    NoChallenge,
    /// The peer took too long.
    #[error("the TLS handshake took too long")]
    TimedOut,
    /// The policy in use is none.
    #[error(transparent)]
    Policy(#[from] InvalidPolicy),
    /// The peer went away, or offered nothing the policy allows.
    #[error("the TLS handshake failed: {0}")]
    Failed(#[from] io::Error),
}

/// What a handshake settled, by the names a trace of it is written with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// The protocol version, such as `TLSv1.3`: no registry names them, and
    /// other mail servers write this.
    pub version: &'static str,
    /// The cipher suite, by its name in the registry of the IANA, which the
    /// `tls` clause of a `Received` header takes (RFC 8314, section 4.3).
    pub cipher: String,
    /// The group of the key exchange, by the name the settings have for it,
    /// for the `group` of that clause. A session of TLS 1.2 that is resumed
    /// has none.
    pub group: Option<&'static str>,
}

impl Negotiated {
    /// What the handshake of `stream` settled; nothing before it is over.
    pub fn of<S>(stream: &ServerStream<S>) -> Option<Self> {
        Self::of_connection(stream.get_ref().1)
    }

    /// What the handshake of `stream`, with another server, settled.
    pub fn of_client<S>(stream: &ClientStream<S>) -> Option<Self> {
        Self::of_connection(stream.get_ref().1)
    }

    fn of_connection(connection: &CommonState) -> Option<Self> {
        Some(Self {
            version: version_name(connection.protocol_version()?)?,
            cipher: cipher_name(connection.negotiated_cipher_suite()?.suite())?,
            group: connection
                .negotiated_key_exchange_group()
                .and_then(|group| group.name().as_str()),
        })
    }
}

/// The name of a version this crate negotiates.
pub(crate) fn version_name(version: ProtocolVersion) -> Option<&'static str> {
    match version {
        ProtocolVersion::TLSv1_2 => Some("TLSv1.2"),
        ProtocolVersion::TLSv1_3 => Some("TLSv1.3"),
        _ => None,
    }
}

/// The name of `suite` in the registry of the IANA, which rustls changes for
/// the suites of TLS 1.3 alone.
pub(crate) fn cipher_name(suite: CipherSuite) -> Option<String> {
    let name = suite.as_str()?;
    Some(match name.strip_prefix("TLS13_") {
        Some(rest) => format!("TLS_{rest}"),
        None => name.to_owned(),
    })
}

/// The server side of TLS.
pub struct ServerTls {
    policy: PolicySource,
    pub(crate) clock: Arc<dyn Clock>,
    certificates: Arc<Certificates>,
    challenges: Arc<Challenges>,
    pub(crate) logged_faults: LoggedFaults,
    /// The configurations of the policy last seen.
    built: Mutex<Option<Arc<Configurations>>>,
}

struct Configurations {
    text: PolicyText,
    https: Arc<ServerConfig>,
    /// Without a certificate: each handshake adds its own.
    smtp: ServerConfig,
    /// The same, under the policy of HTTPS.
    imap: ServerConfig,
    /// That of IMAP, without its protocol.
    submission: ServerConfig,
    challenge: Arc<ServerConfig>,
}

impl ServerTls {
    /// Answers with `certificates`, under the policy `policy` gives at each
    /// handshake.
    pub fn new(
        policy: PolicySource,
        clock: Arc<dyn Clock>,
        certificates: Arc<Certificates>,
    ) -> Self {
        Self {
            policy,
            clock,
            certificates,
            challenges: Arc::default(),
            logged_faults: LoggedFaults::default(),
            built: Mutex::new(None),
        }
    }

    /// Whether there is a certificate for `name`, be it expired or not begun:
    /// for the mail host, whether a handshake on SMTP has one to show, which
    /// the handshake asks again.
    pub fn has_certificate_whatever_its_dates(&self, name: &DomainName) -> bool {
        self.certificates.last(name.as_str()).is_some()
    }

    /// Whether there is a certificate for `name` that is valid now: for the mail
    /// host, whether a client that signs in would take the one it is shown.
    pub fn has_valid_certificate(&self, name: &DomainName) -> bool {
        self.valid_certificate(name.as_str()).is_some()
    }

    /// The certificate of `name`, lowercase, that is valid now.
    fn valid_certificate(&self, name: &str) -> Option<Certificate> {
        self.certificates.get(name, self.clock.now_unix_ms())
    }

    /// Makes the handshake with the peer at the other end of `stream`, in
    /// the time [`TLS_HANDSHAKE_TIMEOUT`] gives it.
    pub async fn accept<S>(
        &self,
        stream: S,
        serves: Serves<'_>,
    ) -> Result<Accepted<S>, HandshakeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, self.handshake(stream, serves))
            .await
            .unwrap_or(Err(HandshakeError::TimedOut))
    }

    async fn handshake<S>(
        &self,
        stream: S,
        serves: Serves<'_>,
    ) -> Result<Accepted<S>, HandshakeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let configurations = self.configurations()?;
        let hello = start.client_hello();
        let name = hello.server_name().map(str::to_ascii_lowercase);
        let verifies = serves == Serves::Https
            && hello
                .alpn()
                .is_some_and(|mut protocols| protocols.any(|protocol| protocol == ACME_TLS));
        if verifies {
            let in_progress = name.is_some_and(|name| self.challenges.get(&name).is_some());
            let answered = start
                .into_stream(Arc::clone(&configurations.challenge))
                .await;
            return match answered {
                Ok(mut stream) => {
                    // The peer may have closed it first.
                    let _ = stream.shutdown().await;
                    Ok(Accepted::Challenge)
                }
                Err(_) if !in_progress => Err(HandshakeError::NoChallenge),
                Err(error) => Err(error.into()),
            };
        }
        let certificate = name
            .as_deref()
            .and_then(|name| self.valid_certificate(name));
        let (configuration, refusal) = match serves {
            Serves::Https => {
                let refusal = match (&name, &certificate) {
                    (None, _) => Some(HandshakeError::NoName),
                    (Some(_), None) => Some(HandshakeError::UnknownName),
                    (Some(_), Some(_)) => None,
                };
                (Arc::clone(&configurations.https), refusal)
            }
            Serves::Smtp { mail_host } => {
                let mail_host = mail_host.as_str();
                let certificate = certificate
                    .or_else(|| self.valid_certificate(mail_host))
                    .or_else(|| self.certificates.last(mail_host));
                let refusal = certificate
                    .is_none()
                    .then_some(HandshakeError::NoCertificate);
                let mut configuration = configurations.smtp.clone();
                configuration.cert_resolver = Arc::new(Chosen(certificate));
                (Arc::new(configuration), refusal)
            }
            Serves::Imap { mail_host } | Serves::Submission { mail_host } => {
                let mail_host = mail_host.as_str();
                let (certificate, missing) = match name.as_deref() {
                    Some(name) if name != mail_host => (certificate, HandshakeError::UnknownName),
                    _ => (
                        self.valid_certificate(mail_host),
                        HandshakeError::NoCertificate,
                    ),
                };
                let refusal = certificate.is_none().then_some(missing);
                let mut configuration = match serves {
                    Serves::Imap { .. } => configurations.imap.clone(),
                    _ => configurations.submission.clone(),
                };
                configuration.cert_resolver = Arc::new(Chosen(certificate));
                (Arc::new(configuration), refusal)
            }
        };
        // Refused or not, rustls answers the peer: with an alert, then.
        match start.into_stream(configuration).await {
            Ok(stream) => Ok(Accepted::Stream(Box::new(stream))),
            Err(error) => Err(refusal.unwrap_or(HandshakeError::Failed(error))),
        }
    }

    /// Answers the TLS-ALPN-01 challenge for `name` with `certificate` until
    /// the value returned is dropped.
    pub fn answer_challenge(&self, name: &DomainName, certificate: Certificate) -> ChallengeAnswer {
        self.challenges
            .lock()
            .insert(name.as_str().to_owned(), certificate);
        ChallengeAnswer {
            challenges: Arc::clone(&self.challenges),
            name: name.as_str().to_owned(),
        }
    }

    /// The configurations of the policy in use now.
    fn configurations(&self) -> Result<Arc<Configurations>, InvalidPolicy> {
        let text = (self.policy)();
        let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(built) = built.as_ref().filter(|built| built.text == text) {
            return Ok(Arc::clone(built));
        }
        let policy = Policy::read(&text)?;
        let build = |policy: &Policy, resolver, protocol| {
            configuration(policy, &self.clock, resolver, protocol)
        };
        let certificates = Arc::new(ByName {
            certificates: Arc::clone(&self.certificates),
            clock: Arc::clone(&self.clock),
        });
        let challenges = Arc::new(OfChallenge(Arc::clone(&self.challenges)));
        let smtp = policy.clone().for_smtp();
        let configurations = Arc::new(Configurations {
            text,
            https: Arc::new(build(&policy, certificates, Some(HTTP_1_1))?),
            smtp: build(&smtp, Arc::new(Chosen(None)), None)?,
            imap: build(&policy, Arc::new(Chosen(None)), Some(IMAP))?,
            submission: build(&policy, Arc::new(Chosen(None)), None)?,
            challenge: Arc::new(build(&policy, challenges, Some(ACME_TLS))?),
        });
        *built = Some(Arc::clone(&configurations));
        Ok(configurations)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the one place that builds server configurations (AD-10)"
)]
fn configuration(
    policy: &Policy,
    clock: &Arc<dyn Clock>,
    resolver: Arc<dyn ResolvesServerCert>,
    protocol: Option<&[u8]>,
) -> Result<ServerConfig, InvalidPolicy> {
    let time = Arc::new(ClockTime(Arc::clone(clock)));
    let mut config = ServerConfig::builder_with_details(policy.provider(), time)
        .with_protocol_versions(policy.versions())
        .map_err(InvalidPolicy::Refused)?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    // The setting lists the suites in the order of the server. rustls has no
    // such choice for the groups, and follows the client.
    config.ignore_client_order = true;
    config.alpn_protocols = protocol.into_iter().map(<[u8]>::to_vec).collect();
    Ok(config)
}

/// The clock of the server as rustls reads it.
pub(crate) struct ClockTime(pub(crate) Arc<dyn Clock>);

impl fmt::Debug for ClockTime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClockTime")
    }
}

impl TimeProvider for ClockTime {
    fn current_time(&self) -> Option<UnixTime> {
        let milliseconds = u64::try_from(self.0.now_unix_ms()).ok()?;
        Some(UnixTime::since_unix_epoch(Duration::from_millis(
            milliseconds,
        )))
    }
}

/// Gives the certificate in use for the name the peer asks.
struct ByName {
    certificates: Arc<Certificates>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for ByName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ByName")
            .field(&self.certificates)
            .finish()
    }
}

impl ResolvesServerCert for ByName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        let certificate = self.certificates.get(&name, self.clock.now_unix_ms())?;
        Some(certificate.certified)
    }
}

/// Gives the certificate chosen for one handshake, whatever the peer asks.
#[derive(Debug)]
struct Chosen(Option<Certificate>);

impl ResolvesServerCert for Chosen {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let certificate = self.0.as_ref()?;
        Some(Arc::clone(&certificate.certified))
    }
}

/// The certificates answering the TLS-ALPN-01 challenges in progress, by
/// name.
#[derive(Debug, Default)]
struct Challenges(Mutex<HashMap<String, Certificate>>);

impl Challenges {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Certificate>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, name: &str) -> Option<Certificate> {
        self.lock().get(name).cloned()
    }
}

#[derive(Debug)]
struct OfChallenge(Arc<Challenges>);

impl ResolvesServerCert for OfChallenge {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        self.0.get(&name).map(|certificate| certificate.certified)
    }
}

/// A TLS-ALPN-01 challenge being answered, until it is dropped.
#[must_use = "the challenge is answered only while this is held"]
pub struct ChallengeAnswer {
    challenges: Arc<Challenges>,
    name: String,
}

impl Drop for ChallengeAnswer {
    fn drop(&mut self) {
        self.challenges.lock().remove(&self.name);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rustls::ServerConnection;
    use tabellarius_types::ManualClock;

    use super::*;

    /// Checks that a server configuration can be made of `policy`.
    pub(crate) fn builds(policy: &Policy) {
        built(policy);
    }

    /// A connection no peer has said anything on.
    pub(crate) fn before_its_handshake() -> ServerConnection {
        let policy = Policy::read(&PolicyText::default()).expect("the defaults");
        ServerConnection::new(Arc::new(built(&policy))).expect("a connection")
    }

    fn built(policy: &Policy) -> ServerConfig {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(0));
        let resolver = Arc::new(ByName {
            certificates: Arc::default(),
            clock: Arc::clone(&clock),
        });
        configuration(policy, &clock, resolver, None)
            .unwrap_or_else(|error| panic!("{policy:?}: {error}"))
    }
}
