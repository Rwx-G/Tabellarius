//! Handshakes over in-memory streams: which are made, with what, and which
//! are refused.

use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, IsCa, Issuer, KeyPair, PublicKeyData,
    SignatureAlgorithm,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{CipherSuite, NamedGroup, ProtocolVersion};
use tabellarius_crypto::{SigningKey, SigningKeyType};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::TLS_HANDSHAKE_TIMEOUT;
use tabellarius_types::{Clock, ManualClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use crate::verifier::{challenge_certificate, client_config};
use crate::{
    Accepted, Certificate, Certificates, ClientStream, ClientTls, ConnectError, HandshakeError,
    PolicySource, PolicyText, ServerTls, Serves, TrustAnchors, TrustAnchorsError,
};

const AT: i64 = 1_796_515_200_000;
const MAIL: &str = "mail.example.com";

pub(crate) fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

pub(crate) fn key(key_type: SigningKeyType) -> Arc<SigningKey> {
    Arc::new(SigningKey::generate(key_type).expect("generated"))
}

/// A key of `crypto` as rcgen takes it.
struct Held(Arc<SigningKey>);

impl PublicKeyData for Held {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self.0.key_type() {
            SigningKeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            SigningKeyType::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        }
    }
}

impl rcgen::SigningKey for Held {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// The certification authority of the tests.
struct Authority {
    params: CertificateParams,
    key: KeyPair,
}

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).expect("no names");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Self {
            params,
            key: KeyPair::generate().expect("generated"),
        }
    }

    fn issue(&self, key: &Arc<SigningKey>, names: &[&str]) -> String {
        let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
        let certificate = CertificateParams::new(names)
            .expect("names")
            .signed_by(
                &Held(Arc::clone(key)),
                &Issuer::from_params(&self.params, &self.key),
            )
            .expect("signed");
        pem(certificate.der())
    }

    /// A file of anchors that holds it alone.
    async fn anchors(&self) -> TrustAnchors {
        let own = self.params.self_signed(&self.key).expect("signed");
        let file = Scratch::new(&pem(own.der()));
        TrustAnchors::read(&file.0).await.expect("an anchor")
    }
}

/// A file removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(content: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "tabellarius-tls-{}-{}.pem",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&path, content).expect("written");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) fn issue(key: &Arc<SigningKey>, names: &[&str]) -> String {
    Authority::new().issue(key, names)
}

fn pem(der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in der.chunks(48) {
        for part in line.chunks(3) {
            let bits = part
                .iter()
                .chain(&[0, 0])
                .take(3)
                .fold(0, |bits, byte| bits << 8 | usize::from(*byte));
            for digit in 0..4 {
                text.push(if digit <= part.len() {
                    char::from(DIGITS[bits >> (18 - 6 * digit) & 63])
                } else {
                    '='
                });
            }
        }
        text.push('\n');
    }
    text + "-----END CERTIFICATE-----\n"
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(AT))
}

/// A policy the test can change.
#[derive(Clone, Default)]
struct Policies(Arc<Mutex<PolicyText>>);

impl Policies {
    fn set(&self, change: impl FnOnce(&mut PolicyText)) {
        change(&mut self.0.lock().expect("not poisoned"));
    }

    fn source(&self) -> PolicySource {
        let text = Arc::clone(&self.0);
        Arc::new(move || text.lock().expect("not poisoned").clone())
    }
}

/// A server with a certificate for [`MAIL`], and what its clients trust.
struct Site {
    authority: Authority,
    anchors: TrustAnchors,
    policies: Policies,
    certificates: Arc<Certificates>,
    server: Arc<ServerTls>,
}

impl Site {
    async fn new() -> Self {
        let authority = Authority::new();
        let policies = Policies::default();
        let certificates = Arc::new(Certificates::default());
        let site = Self {
            anchors: authority.anchors().await,
            server: Arc::new(ServerTls::new(
                policies.source(),
                clock(),
                Arc::clone(&certificates),
            )),
            authority,
            policies,
            certificates,
        };
        site.renew(SigningKeyType::EcdsaP256);
        site
    }

    /// Puts another certificate for [`MAIL`], of another key, in use.
    fn renew(&self, key_type: SigningKeyType) {
        let key = key(key_type);
        let chain = self.authority.issue(&key, &[MAIL]);
        let certificate =
            Certificate::from_chain(chain.as_bytes(), key, &[name(MAIL)]).expect("accepted");
        self.certificates.replace([(name(MAIL), certificate)]);
    }

    /// A handshake for `host` of a client with the policy `client`.
    async fn handshake(
        &self,
        serves: Serves,
        client: PolicyText,
        host: &str,
    ) -> (
        Result<Accepted<DuplexStream>, HandshakeError>,
        Result<ClientStream<DuplexStream>, ConnectError>,
    ) {
        let (near, far) = duplex(64 * 1024);
        let client = ClientTls::new(Arc::new(move || client.clone()), clock());
        tokio::join!(
            self.server.accept(far, serves),
            client.connect(&self.anchors, host, near)
        )
    }
}

fn groups(groups: &str) -> PolicyText {
    PolicyText {
        groups: groups.to_owned(),
        ..PolicyText::default()
    }
}

fn group(stream: &ClientStream<DuplexStream>) -> NamedGroup {
    let negotiated = stream.get_ref().1.negotiated_key_exchange_group();
    negotiated.expect("negotiated").name()
}

#[tokio::test]
async fn a_hybrid_client_gets_the_hybrid_group_and_a_classical_one_x25519() {
    let site = Site::new().await;
    for (offered, expected) in [
        (PolicyText::default(), NamedGroup::X25519MLKEM768),
        (groups("X25519,secp256r1"), NamedGroup::X25519),
        // The group the client made its key for, sparing a round trip.
        (groups("secp256r1,X25519"), NamedGroup::secp256r1),
        (groups("secp384r1"), NamedGroup::secp384r1),
    ] {
        for serves in [Serves::Https, Serves::Smtp] {
            let (accepted, connected) = site.handshake(serves, offered.clone(), MAIL).await;
            let connected = connected.expect("trusted");
            assert_eq!(group(&connected), expected, "{offered:?}");
            let Ok(Accepted::Stream(mut stream)) = accepted else {
                panic!("{accepted:?}")
            };
            stream.write_all(b"hello").await.expect("written");
            stream.shutdown().await.expect("closed");
            let mut read = String::new();
            let mut connected = connected;
            connected.read_to_string(&mut read).await.expect("read");
            assert_eq!(read, "hello");
        }
    }
}

#[tokio::test]
async fn a_name_without_a_certificate_and_no_name_are_refused() {
    let site = Site::new().await;
    for (host, expected) in [
        ("content.mail.example.com", "UnknownName"),
        ("example.com", "UnknownName"),
        // rustls sends no name for an address.
        ("192.0.2.1", "NoName"),
    ] {
        let (accepted, connected) = site
            .handshake(Serves::Https, PolicyText::default(), host)
            .await;
        // An alert: a client that distrusts a certificate was shown one.
        let told = connected.expect_err(host).to_string();
        assert!(told.contains("received fatal alert"), "{host}: {told}");
        let refused = accepted.expect_err(host);
        assert_eq!(format!("{refused:?}"), expected, "{host}");
    }
    let (accepted, connected) = site
        .handshake(Serves::Https, PolicyText::default(), "MAIL.example.com")
        .await;
    accepted.expect("in any case");
    connected.expect("in any case");
}

/// A ClientHello of TLS 1.1, which rustls cannot make. But for its version,
/// the server would accept it.
fn hello_of_tls_1_1() -> Vec<u8> {
    let mut extensions = vec![0, 0]; // The name of the server.
    let host = MAIL.as_bytes();
    let length = |more: usize| ((host.len() + more) as u16).to_be_bytes();
    extensions.extend(length(5));
    extensions.extend(length(3));
    extensions.push(0);
    extensions.extend(length(0));
    extensions.extend(host);
    extensions.extend([0, 10, 0, 4, 0, 2, 0, 29]); // X25519.
    extensions.extend([0, 13, 0, 4, 0, 2, 4, 3]); // ECDSA, P-256, SHA-256.

    let mut body = vec![3, 2];
    body.extend([7; 32]);
    body.push(0); // No session.
    body.extend([0, 2, 0xc0, 0x09]); // ECDHE-ECDSA-AES128-SHA.
    body.extend([1, 0]); // No compression.
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);

    let mut record = vec![22, 3, 1];
    record.extend((body.len() as u16 + 4).to_be_bytes());
    record.extend([1, 0]);
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    record
}

#[tokio::test]
async fn tls_1_1_is_refused_with_an_alert() {
    let site = Site::new().await;
    for serves in [Serves::Https, Serves::Smtp] {
        let (mut near, far) = duplex(64 * 1024);
        near.write_all(&hello_of_tls_1_1()).await.expect("written");
        let refused = site.server.accept(far, serves).await.expect_err("refused");
        assert!(matches!(refused, HandshakeError::Failed(_)), "{refused:?}");
        let mut answer = Vec::new();
        near.read_to_end(&mut answer).await.expect("closed");
        // A fatal alert, protocol_version.
        assert_eq!(answer[0], 21, "{answer:?}");
        assert_eq!(answer[5..], [2, 70], "{answer:?}");
    }
}

#[tokio::test]
async fn a_change_of_the_policy_is_followed_by_the_next_handshake() {
    let site = Site::new().await;
    let connect = async || {
        site.handshake(Serves::Https, PolicyText::default(), MAIL)
            .await
            .1
    };
    let before = connect().await.expect("the default");
    assert_eq!(group(&before), NamedGroup::X25519MLKEM768);

    site.policies
        .set(|text| text.groups = "secp256r1".to_owned());
    let after = connect().await.expect("other groups");
    assert_eq!(group(&after), NamedGroup::secp256r1);

    let suite = CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;
    site.policies.set(|text| text.suites = format!("{suite:?}"));
    let after = connect().await.expect("another suite");
    let negotiated = after.get_ref().1.negotiated_cipher_suite();
    assert_eq!(negotiated.expect("negotiated").suite(), suite);

    let old = PolicyText {
        suites: "TLS13_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_owned(),
        ..PolicyText::default()
    };
    site.policies.set(|text| *text = PolicyText::default());
    let (_, connected) = site.handshake(Serves::Https, old, MAIL).await;
    let version = connected.expect("connected").get_ref().1.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
}

#[tokio::test]
async fn the_suite_is_the_one_the_server_prefers_and_the_group_the_client_does() {
    use CipherSuite::*;
    let site = Site::new().await;
    let text = |suites: &[CipherSuite], groups: &str| PolicyText {
        suites: suites
            .iter()
            .map(|suite| format!("{suite:?}"))
            .collect::<Vec<_>>()
            .join(","),
        groups: groups.to_owned(),
        ..PolicyText::default()
    };
    let (aes, chacha) = (TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256);
    for (server, client) in [
        ([aes, chacha], [chacha, aes]),
        ([chacha, aes], [aes, chacha]),
    ] {
        site.policies
            .set(|policy| *policy = text(&server, "X25519,secp256r1"));
        let client = text(&client, "secp256r1,X25519");
        let (_, connected) = site.handshake(Serves::Https, client, MAIL).await;
        let connected = connected.expect("connected");
        let suite = connected.get_ref().1.negotiated_cipher_suite();
        assert_eq!(suite.expect("negotiated").suite(), server[0]);
        assert_eq!(group(&connected), NamedGroup::secp256r1);
    }
}

/// A client of TLS 1.2 alone, which no floor of this crate makes.
fn client_of_tls_1_2(anchors: &TrustAnchors) -> tokio_rustls::TlsConnector {
    let mut config = client_config(&[&rustls::version::TLS12]);
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        anchors.store(),
        Arc::new(default_provider()),
    );
    config
        .dangerous()
        .set_certificate_verifier(verifier.build().expect("a verifier"));
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

#[tokio::test]
async fn the_floor_refuses_what_is_below_it() {
    let site = Site::new().await;
    let connector = client_of_tls_1_2(&site.anchors);
    let connect = async || {
        let (near, far) = duplex(64 * 1024);
        let host = ServerName::try_from(MAIL).expect("a name");
        tokio::join!(
            site.server.accept(far, Serves::Https),
            connector.connect(host, near)
        )
        .1
    };
    connect().await.expect("on the floor");
    site.policies.set(|text| text.floor = "1.3".to_owned());
    connect().await.expect_err("below the floor");
}

#[tokio::test]
async fn smtp_serves_a_classical_peer_whatever_the_setting_says() {
    let site = Site::new().await;
    site.policies
        .set(|text| text.groups = "X25519MLKEM768".to_owned());
    let classical = || groups("X25519");
    let (_, connected) = site.handshake(Serves::Smtp, classical(), MAIL).await;
    assert_eq!(group(&connected.expect("served")), NamedGroup::X25519);
    let (_, connected) = site.handshake(Serves::Https, classical(), MAIL).await;
    connected.expect_err("the setting holds on HTTPS");
}

/// Each handshake verifies the certificate and the signature made with its
/// key, so one of the old certificate with the new key would fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_during_a_replacement_gets_a_certificate_with_its_own_key() {
    let site = Arc::new(Site::new().await);
    let mut peers = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let site = Arc::clone(&site);
        peers.spawn(async move {
            for _ in 0..50 {
                let (accepted, connected) = site
                    .handshake(Serves::Https, PolicyText::default(), MAIL)
                    .await;
                accepted.expect("accepted");
                connected.expect("verified");
            }
        });
    }
    let mut round = 0;
    while !peers.is_empty() {
        site.renew(SigningKeyType::ALL[round % SigningKeyType::ALL.len()]);
        round += 1;
        while let Some(done) = peers.try_join_next() {
            done.expect("every handshake succeeded");
        }
        tokio::task::yield_now().await;
    }
    assert!(round > 1, "nothing was replaced meanwhile");
}

#[tokio::test]
async fn a_connection_outlives_the_certificate_it_began_with() {
    let site = Site::new().await;
    let served = |stream: &ClientStream<DuplexStream>| {
        let chain = stream.get_ref().1.peer_certificates();
        chain.expect("verified")[0].clone()
    };
    let shaken = async || {
        let (accepted, connected) = site
            .handshake(Serves::Https, PolicyText::default(), MAIL)
            .await;
        match accepted.expect("accepted") {
            Accepted::Stream(stream) => (stream, connected.expect("verified")),
            Accepted::Challenge => panic!("no challenge was asked for"),
        }
    };
    let (mut server, mut client) = shaken().await;
    site.renew(SigningKeyType::EcdsaP256);
    let (_, renewed) = shaken().await;
    assert_ne!(served(&renewed), served(&client));
    client.write_all(b"still").await.expect("sent");
    client.flush().await.expect("sent");
    let mut read = [0; 5];
    server.read_exact(&mut read).await.expect("read");
    assert_eq!(&read, b"still");
}

#[tokio::test]
async fn a_challenge_is_answered_while_it_is_in_progress_and_carries_nothing_else() {
    let site = Site::new().await;
    let content = "content.mail.example.com";
    let key = key(SigningKeyType::EcdsaP256);
    let mut params = CertificateParams::new([content.to_owned()]).expect("a name");
    params.custom_extensions = vec![CustomExtension::new_acme_identifier(&[7; 32])];
    let answer = params.self_signed(&Held(Arc::clone(&key))).expect("signed");
    let answer = answer.der().to_vec();
    let certificate = Certificate::for_challenge(answer.clone(), key).expect("dated");

    let verify = async |serves, host: &'static str| {
        let (near, far) = duplex(64 * 1024);
        tokio::join!(
            site.server.accept(far, serves),
            challenge_certificate(host, near)
        )
    };

    let (refused, connected) = verify(Serves::Https, content).await;
    assert!(
        matches!(refused, Err(HandshakeError::NoChallenge)),
        "{refused:?}"
    );
    connected.expect_err("refused");

    let held = site.server.answer_challenge(&name(content), certificate);
    let (answered, connected) = verify(Serves::Https, content).await;
    assert!(matches!(answered, Ok(Accepted::Challenge)), "{answered:?}");
    assert_eq!(connected.expect("answered"), answer);

    // Neither the certificate in use nor another listener answers it.
    let (refused, _) = verify(Serves::Https, MAIL).await;
    assert!(
        matches!(refused, Err(HandshakeError::NoChallenge)),
        "{refused:?}"
    );
    let (accepted, _) = verify(Serves::Smtp, content).await;
    assert!(
        matches!(accepted, Err(HandshakeError::UnknownName)),
        "{accepted:?}"
    );
    // Nor does an ordinary handshake show the certificate of a challenge.
    let (accepted, _) = site
        .handshake(Serves::Https, PolicyText::default(), content)
        .await;
    assert!(
        matches!(accepted, Err(HandshakeError::UnknownName)),
        "{accepted:?}"
    );

    drop(held);
    let (refused, _) = verify(Serves::Https, content).await;
    assert!(
        matches!(refused, Err(HandshakeError::NoChallenge)),
        "{refused:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_finish_is_cut_at_the_deadline() {
    let site = Site::new().await;
    let started = clock_of_tokio();
    let (_near, far) = duplex(1024);
    let refused = site.server.accept(far, Serves::Https).await;
    assert!(
        matches!(refused, Err(HandshakeError::TimedOut)),
        "{refused:?}"
    );
    assert_eq!(started.elapsed(), TLS_HANDSHAKE_TIMEOUT);
}

#[expect(
    clippy::disallowed_methods,
    reason = "the paused clock of the test runtime"
)]
fn clock_of_tokio() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

#[tokio::test]
async fn a_server_no_anchor_vouches_for_is_not_connected_to() {
    let site = Site::new().await;
    let stranger = Authority::new().anchors().await;
    let (near, far) = duplex(64 * 1024);
    let client = ClientTls::new(Policies::default().source(), clock());
    let (_, connected) = tokio::join!(
        site.server.accept(far, Serves::Https),
        client.connect(&stranger, MAIL, near)
    );
    assert!(matches!(connected, Err(ConnectError::Handshake(_))));
}

#[tokio::test]
async fn an_empty_or_missing_file_of_anchors_is_named() {
    let empty = Scratch::new("no certificate here\n");
    let error = TrustAnchors::read(&empty.0).await.expect_err("empty");
    assert!(matches!(error, TrustAnchorsError::Empty(_)));
    assert!(error.to_string().contains(&*empty.0.to_string_lossy()));
    let missing = std::path::Path::new("/nowhere/ca.pem");
    let error = TrustAnchors::read(missing).await.expect_err("missing");
    assert!(error.to_string().contains("/nowhere/ca.pem"), "{error}");
}

#[test]
fn nothing_shows_the_key_of_a_certificate() {
    let key = key(SigningKeyType::EcdsaP256);
    let chain = issue(&key, &[MAIL]);
    let certificate =
        Certificate::from_chain(chain.as_bytes(), key, &[name(MAIL)]).expect("accepted");
    let shown = format!("{:?}", certificate.certified.key);
    assert_eq!(shown, "HeldKey { scheme: ECDSA_NISTP256_SHA256, .. }");
}

/// The paths are those of the host, but for where they start.
#[tokio::test]
async fn the_first_bundle_there_is_gives_the_anchors() {
    let own = |authority: &Authority| {
        let own = authority.params.self_signed(&authority.key);
        pem(own.expect("signed").der())
    };
    let absent = std::env::temp_dir().join("tabellarius-tls-no-such-bundle.pem");
    let (first, second) = (Authority::new(), Authority::new());
    let first = Scratch::new(&own(&first));
    let second = Scratch::new(&own(&second).repeat(2));
    let read = async |paths: &[&std::path::Path]| {
        let anchors = TrustAnchors::of_first(paths).await;
        anchors.map(|anchors| anchors.store().len())
    };
    assert_eq!(read(&[&absent, &first.0, &second.0]).await.ok(), Some(1));
    assert_eq!(read(&[&second.0, &first.0]).await.ok(), Some(2));
    let none = read(&[&absent]).await.expect_err("none there");
    assert!(matches!(&none, TrustAnchorsError::NoBundle(_)), "{none}");
    assert!(none.to_string().contains("no-such-bundle"), "{none}");
    // One that is there and holds nothing is not passed over in silence.
    let empty = Scratch::new("");
    let refused = read(&[&empty.0, &first.0]).await.expect_err("empty");
    assert!(matches!(refused, TrustAnchorsError::Empty(_)), "{refused}");
}
