//! Outbound: EHLO, STARTTLS, EHLO, QUIT against one destination under the
//! AD-10 retry policy. No mail is ever sent.
//!
//! 1. First attempt offers X25519MLKEM768 then the classical groups.
//! 2. A TLS failure a group list may cure gets one retry with an explicit
//!    classical-only list (FR-41): a failure caused by the hybrid share,
//!    such as a middlebox dropping the larger ClientHello. A protocol-version
//!    refusal or a STARTTLS refused with an SMTP reply is not curable.
//! 3. If TLS still failed, an opportunistic destination gets one plaintext
//!    retry; a policy-required one (DANE, MTA-STS `enforce`, a TLS
//!    requirement) gets none and the delivery fails.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, ClientConnection, DigitallySignedStruct, Error, PeerIncompatible,
    SignatureScheme,
};

use crate::policy;
use crate::record::Record;
use crate::smtp::{self, Reply};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Target {
    pub host: String,
    pub port: u16,
    pub peer: String,
    pub ehlo: String,
    pub required: bool,
}

/// Opportunistic port 25: the server certificate is recorded (SHA-256 of
/// the leaf), never verified. Handshake signatures are still checked, so
/// the record is of a key the peer actually holds.
#[derive(Debug)]
pub struct RecordingVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    leaf_sha256: Mutex<Option<String>>,
}

impl RecordingVerifier {
    pub fn new() -> Self {
        Self {
            algorithms: aws_lc_rs::default_provider().signature_verification_algorithms,
            leaf_sha256: Mutex::new(None),
        }
    }

    fn leaf_sha256(&self) -> Option<String> {
        self.leaf_sha256
            .lock()
            .expect("the lock is never poisoned")
            .clone()
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let digest = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, end_entity.as_ref());
        let hex = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        *self.leaf_sha256.lock().expect("the lock is never poisoned") = Some(hex);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

enum Failure {
    /// Before TLS: connection, greeting or EHLO.
    Smtp(io::Error),
    /// The peer does not advertise STARTTLS.
    NoStartTls,
    /// STARTTLS was refused, or the handshake or the session over TLS
    /// failed at the TLS layer.
    Tls {
        detail: String,
        group_list_may_help: bool,
    },
}

struct Attempt {
    name: &'static str,
    offered: Vec<String>,
    version: Option<String>,
    group: Option<String>,
    suite: Option<String>,
    handshake: Option<String>,
    cert_sha256: Option<String>,
    outcome: Result<(), Failure>,
}

impl Attempt {
    fn new(name: &'static str, offered: Vec<String>) -> Self {
        Self {
            name,
            offered,
            version: None,
            group: None,
            suite: None,
            handshake: None,
            cert_sha256: None,
            outcome: Ok(()),
        }
    }

    fn record(&self, target: &Target, is_final: bool) -> Record {
        let (outcome, detail) = match &self.outcome {
            Ok(()) => ("ok", None),
            Err(Failure::Smtp(error)) => ("fail", Some(format!("smtp: {error}"))),
            Err(Failure::NoStartTls) if target.required => ("fail", Some("no STARTTLS".to_owned())),
            Err(Failure::NoStartTls) => ("no-starttls", None),
            Err(Failure::Tls { detail, .. }) => ("fail", Some(format!("tls: {detail}"))),
        };
        Record::default()
            .str("peer", &target.peer)
            .str("host", &target.host)
            .str("direction", "outbound")
            .str("attempt", self.name)
            .bool("required", target.required)
            .list("offered", self.offered.clone())
            .opt("version", self.version.clone())
            .opt("group", self.group.clone())
            .opt("suite", self.suite.clone())
            .opt("handshake", self.handshake.clone())
            .opt("cert_sha256", self.cert_sha256.clone())
            .str("outcome", outcome)
            .opt("detail", detail)
            .bool("final", is_final)
    }
}

/// Runs the policy against `target` and prints one record per attempt.
pub fn run(target: &Target) {
    let mut attempts = vec![tls_attempt(target, "hybrid", policy::hybrid_first())];
    if matches!(
        attempts[0].outcome,
        Err(Failure::Tls {
            group_list_may_help: true,
            ..
        })
    ) {
        attempts.push(tls_attempt(target, "classical-retry", policy::classical()));
    }
    let tls_failed = attempts
        .last()
        .is_some_and(|attempt| matches!(attempt.outcome, Err(Failure::Tls { .. })));
    if tls_failed && !target.required {
        attempts.push(plaintext_attempt(target));
    }
    let last = attempts.len() - 1;
    for (index, attempt) in attempts.iter().enumerate() {
        attempt.record(target, index == last).emit();
    }
}

fn connect(target: &Target) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = (target.host.as_str(), target.port)
        .to_socket_addrs()?
        .collect();
    let address = addresses
        .iter()
        .find(|address| address.is_ipv4())
        .or(addresses.first())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))?;
    let stream = TcpStream::connect_timeout(address, CONNECT_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(stream)
}

fn greet(stream: &mut (impl Read + Write), ehlo: &str) -> io::Result<Reply> {
    smtp::exchange(stream, None, 220)?;
    smtp::exchange(stream, Some(&format!("EHLO {ehlo}")), 250)
}

fn quit(stream: &mut (impl Read + Write)) {
    // The session already proved what it had to; a peer that drops the
    // connection instead of answering QUIT changes nothing.
    let _ = smtp::exchange(stream, Some("QUIT"), 221);
}

fn tls_attempt(
    target: &Target,
    name: &'static str,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Attempt {
    let mut attempt = Attempt::new(name, policy::group_names(&groups));
    let verifier = Arc::new(RecordingVerifier::new());
    attempt.outcome = starttls(target, groups, Arc::clone(&verifier), &mut attempt);
    attempt.cert_sha256 = verifier.leaf_sha256();
    attempt
}

fn starttls(
    target: &Target,
    groups: Vec<&'static dyn SupportedKxGroup>,
    verifier: Arc<RecordingVerifier>,
    attempt: &mut Attempt,
) -> Result<(), Failure> {
    let mut tcp = connect(target).map_err(Failure::Smtp)?;
    let capabilities = greet(&mut tcp, &target.ehlo).map_err(Failure::Smtp)?;
    if !capabilities
        .lines
        .iter()
        .any(|line| line.eq_ignore_ascii_case("STARTTLS"))
    {
        quit(&mut tcp);
        return Err(Failure::NoStartTls);
    }
    smtp::send(&mut tcp, "STARTTLS").map_err(Failure::Smtp)?;
    let reply = smtp::read_reply(&mut tcp).map_err(Failure::Smtp)?;
    if reply.code != 220 {
        quit(&mut tcp);
        return Err(Failure::Tls {
            detail: format!(
                "STARTTLS answered {} {}",
                reply.code,
                reply.lines.first().map_or("", String::as_str)
            ),
            group_list_may_help: false,
        });
    }

    let config = policy::client_config(groups, verifier).map_err(rustls_failure)?;
    let server_name = ServerName::try_from(target.host.clone())
        .map_err(|error| Failure::Smtp(io::Error::new(io::ErrorKind::InvalidInput, error)))?;
    let mut connection =
        ClientConnection::new(Arc::new(config), server_name).map_err(rustls_failure)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut tcp).map_err(io_failure)?;
    }
    attempt.version = connection
        .protocol_version()
        .map(|version| format!("{version:?}"));
    attempt.group = connection
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()));
    attempt.suite = connection
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()));
    attempt.handshake = connection.handshake_kind().map(|kind| format!("{kind:?}"));

    let mut tls = rustls::Stream::new(&mut connection, &mut tcp);
    smtp::exchange(&mut tls, Some(&format!("EHLO {}", target.ehlo)), 250)
        .map_err(post_handshake_failure)?;
    quit(&mut tls);
    Ok(())
}

fn plaintext_attempt(target: &Target) -> Attempt {
    let mut attempt = Attempt::new("plaintext-retry", Vec::new());
    attempt.outcome = connect(target)
        .and_then(|mut tcp| {
            greet(&mut tcp, &target.ehlo)?;
            quit(&mut tcp);
            Ok(())
        })
        .map_err(Failure::Smtp);
    attempt
}

/// A refusal of the protocol version cannot be cured by another group list.
fn version_related(error: &Error) -> bool {
    matches!(
        error,
        Error::AlertReceived(AlertDescription::ProtocolVersion)
            | Error::PeerIncompatible(
                PeerIncompatible::ServerDoesNotSupportTls12Or13
                    | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
                    | PeerIncompatible::SupportedVersionsExtensionRequired
            )
    )
}

fn rustls_failure(error: Error) -> Failure {
    Failure::Tls {
        group_list_may_help: !version_related(&error),
        detail: error.to_string(),
    }
}

fn io_failure(error: io::Error) -> Failure {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
    {
        Some(tls_error) => rustls_failure(tls_error.clone()),
        None => Failure::Tls {
            detail: format!("{:?}: {error}", error.kind()),
            group_list_may_help: true,
        },
    }
}

/// After the handshake, an SMTP reply the client did not expect is an SMTP
/// failure; a TLS error, a timeout or a dropped connection is a TLS one.
fn post_handshake_failure(error: io::Error) -> Failure {
    let wraps_tls = error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<Error>().is_some());
    let transport = matches!(
        error.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    );
    if wraps_tls || transport {
        io_failure(error)
    } else {
        Failure::Smtp(error)
    }
}
