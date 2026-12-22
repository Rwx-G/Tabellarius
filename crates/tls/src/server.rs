//! Handshakes the server answers.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::UnixTime;
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::time_provider::TimeProvider;
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::TLS_HANDSHAKE_TIMEOUT;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::LazyConfigAcceptor;

use crate::certificates::{Certificate, Certificates};
use crate::policy::{InvalidPolicy, Policy, PolicySource, PolicyText};

/// The protocol a certification authority offers to verify a TLS-ALPN-01
/// challenge (RFC 8737, section 6.2).
const ACME_TLS: &[u8] = b"acme-tls/1";
const HTTP_1_1: &[u8] = b"http/1.1";

/// What a listener serves behind TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Serves {
    /// HTTPS, and with it the TLS-ALPN-01 challenges.
    Https,
    /// SMTP, whose peers may know no post-quantum group.
    Smtp,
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

/// The server side of TLS.
pub struct ServerTls {
    policy: PolicySource,
    clock: Arc<dyn Clock>,
    certificates: Arc<Certificates>,
    challenges: Arc<Challenges>,
    /// The configurations of the policy last seen.
    built: Mutex<Option<Arc<Configurations>>>,
}

struct Configurations {
    text: PolicyText,
    https: Arc<ServerConfig>,
    smtp: Arc<ServerConfig>,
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
            built: Mutex::new(None),
        }
    }

    /// Makes the handshake with the peer at the other end of `stream`, in
    /// the time [`TLS_HANDSHAKE_TIMEOUT`] gives it.
    pub async fn accept<S>(&self, stream: S, serves: Serves) -> Result<Accepted<S>, HandshakeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, self.handshake(stream, serves))
            .await
            .unwrap_or(Err(HandshakeError::TimedOut))
    }

    async fn handshake<S>(&self, stream: S, serves: Serves) -> Result<Accepted<S>, HandshakeError>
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
        let refusal = match name {
            None => Some(HandshakeError::NoName),
            Some(name) => {
                let certificate = self.certificates.get(&name, self.clock.now_unix_ms());
                certificate.is_none().then_some(HandshakeError::UnknownName)
            }
        };
        let configuration = match serves {
            Serves::Https => &configurations.https,
            Serves::Smtp => &configurations.smtp,
        };
        // Refused or not, rustls answers the peer: with an alert, then.
        match start.into_stream(Arc::clone(configuration)).await {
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
            configuration(policy, &self.clock, resolver, protocol).map(Arc::new)
        };
        let certificates = || {
            Arc::new(ByName {
                certificates: Arc::clone(&self.certificates),
                clock: Arc::clone(&self.clock),
            })
        };
        let smtp = policy.clone().for_smtp();
        let configurations = Arc::new(Configurations {
            text,
            https: build(&policy, certificates(), Some(HTTP_1_1))?,
            smtp: build(&smtp, certificates(), None)?,
            challenge: build(
                &policy,
                Arc::new(OfChallenge(Arc::clone(&self.challenges))),
                Some(ACME_TLS),
            )?,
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
    use tabellarius_types::ManualClock;

    use super::*;

    /// Checks that a server configuration can be made of `policy`.
    pub(crate) fn builds(policy: &Policy) {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(0));
        let resolver = Arc::new(ByName {
            certificates: Arc::default(),
            clock: Arc::clone(&clock),
        });
        configuration(policy, &clock, resolver, None)
            .unwrap_or_else(|error| panic!("{policy:?}: {error}"));
    }
}
